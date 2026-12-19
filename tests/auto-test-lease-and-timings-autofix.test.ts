// SPEED-PROCESS-NEXT b: stale fast-test timing seed entries never reach shard packing (the seed is never re-synced per
// branch or per batch: tests/merge-train-timings-churn.test.ts), and pre-dispatch lease expansion pulls in the uncontested direct test importers of a non-kernel job's leased files. Real
// git repos and the real dispatch lease expansion.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, test } from 'node:test'
import { expandDirectTestImportersForLease } from '../scripts/lib/dispatch-lease-rules.mts'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
type Shard = { files: string[]; expectedMs: number }
const batches = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')).href
)) as {
  seedExpectedMs(seed: Map<string, number>): (file: string) => number
  packShards(input: {
    files: string[]
    shardTotal: number
    expectedMs: (f: string) => number
  }): Shard[]
}
type LeaseNode = { id: string; lease: string[] }
const dagLease = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag-lease.mjs')).href
)) as {
  orderConcurrentLeases(nodes: object[], err: ErrorConstructor, ctx: object): LeaseNode[]
}
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function gitRepo(prefix: string, files: Record<string, string>) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const write = (fs: Record<string, string>) => {
    for (const [p, body] of Object.entries(fs)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
  }
  git('init', '-q', '-b', 'main')
  write(files)
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  return { root, repo, git, write }
}

const seedJson = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`

describe('fast-test timing seed at runtime', () => {
  test('stale seed entries never reach shard packing (runtime ignores them)', () => {
    const seed = new Map([
      ['tests/a.test.ts', 4000],
      ['tests/deleted.test.ts', 9000],
    ])
    const shards = batches.packShards({
      files: ['tests/a.test.ts', 'tests/new.test.ts'],
      shardTotal: 2,
      expectedMs: batches.seedExpectedMs(seed),
    })
    assert.deepEqual(shards.flatMap(s => s.files).sort(), ['tests/a.test.ts', 'tests/new.test.ts'])
  })
})

describe('expandDirectTestImportersForLease + pre-dispatch admission', () => {
  const importA = "import { a } from '../src/a.ts'\nexport const t = a\n"
  const files = {
    [TIMINGS_SEED_REL]: seedJson({}),
    'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
    'scripts/tool.mts': 'export const tool = 1\n',
    'src/a.ts': 'export const a = 1\nexport type A = number\n',
    'src/b.ts': 'export const b = 1\n',
    'src/server/kernel/k.ts': 'export const k = 1\n',
    'tests/a.test.ts': importA,
    'tests/a-type.test.ts': "import type { A } from '../src/a.ts'\nexport const t: A = 1\n",
    'tests/b.test.ts': "import { b } from '../src/b.ts'\nexport const t = b\n",
    'tests/held.test.ts': importA,
    'tests/k.test.ts': "import { k } from '../src/server/kernel/k.ts'\nexport const t = k\n",
    'tests/leased.test.ts': importA,
    'tests/sibling.test.ts': importA,
    'tests/sim/deep.test.ts': "import { a } from '../../src/a.ts'\nexport const t = a\n",
    'tests/tool.test.ts': "import { tool } from '../scripts/tool.mts'\nexport const t = tool\n",
  }

  test('direct runtime importers of literal leased files, minus leased / kernel / type-only', () => {
    const fx = gitRepo('kovo-auto-lease-', files)
    const lease = ['src/a.ts', 'scripts/tool.mts', 'src/server/kernel/k.ts', 'tests/leased.test.ts']
    assert.deepEqual(expandDirectTestImportersForLease(lease, fx.repo), {
      kind: 'expanded',
      files: [
        'tests/a.test.ts',
        'tests/held.test.ts',
        'tests/sibling.test.ts',
        'tests/sim/deep.test.ts',
        'tests/tool.test.ts',
      ],
    })
    // A wildcard glob never fans out to its whole subtree's importers.
    assert.deepEqual(expandDirectTestImportersForLease(['src/*.ts'], fx.repo), {
      kind: 'expanded',
      files: [],
    })
    rmSync(join(fx.repo, 'scripts/kernel-manifest.json'))
    assert.equal(expandDirectTestImportersForLease(lease, fx.repo).kind, 'unreadable')
  })

  test('dispatch admits only uncontested importers of non-kernel jobs and logs AUTO_LEASE_EXPANDED', () => {
    const fx = gitRepo('kovo-auto-lease-dispatch-', files)
    const state = join(fx.root, 'state')
    mkdirSync(state)
    // An active registry worker holds tests/held.test.ts (dirty in its own worktree).
    const wt = join(fx.root, 'wt-holder')
    fx.git('worktree', 'add', '-q', '-b', 'agents/holder', wt, 'main')
    writeFileSync(join(wt, 'tests/held.test.ts'), 'export const held = 1\n')
    const worker = {
      status: 'running',
      pid: process.pid,
      worktree: wt,
      mode: 'implement',
      stream: 'holder',
    }
    writeFileSync(
      join(state, 'worker-registry.json'),
      JSON.stringify({ version: 1, workers: { holder: worker } }),
    )
    const node = (id: string, lease: string[], job: Record<string, unknown> = {}) => ({
      id,
      dependsOn: [],
      lease,
      job: { mode: 'implement', stream: id, ...job },
    })
    const lines: string[] = []
    const out = dagLease.orderConcurrentLeases(
      [
        node('w', ['src/a.ts']),
        node('s', ['tests/sibling.test.ts']),
        node('kj', ['src/b.ts'], { allowKernel: true }),
      ],
      Error,
      {
        repoRoot: fx.repo,
        env: { ...process.env, KOVO_STATE_DIR: state },
        say: (l: string) => lines.push(l),
      },
    )
    const w = ['src/a.ts', 'tests/a.test.ts', 'tests/leased.test.ts', 'tests/sim/deep.test.ts']
    assert.deepEqual(out.find(n => n.id === 'w')?.lease, w)
    assert.deepEqual(
      out.find(n => n.id === 'kj')?.lease,
      ['src/b.ts'],
      'kernel jobs never auto-expand',
    )
    assert.ok(lines.includes('[kovo-dispatch] AUTO_LEASE_EXPANDED job=w added=3'), lines.join('\n'))
    assert.ok(
      lines.some(l =>
        /SKIPPED job=w files=tests\/held\.test\.ts reason=held holders=holder/.test(l),
      ),
    )
    assert.ok(
      lines.some(l => /SKIPPED job=w files=tests\/sibling\.test\.ts reason=held holders=s/.test(l)),
    )
  })
})
