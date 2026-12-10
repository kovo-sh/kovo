/**
 * scripts/merge-train-export-radar.mts: after main removes / renames an export, every in-flight branch (merge-train
 * queue ticket or live registry worktree) whose diff newly imports it gets ONE `EXPORT_RADAR` log line + JSONL
 * record; branches that don't (or that imported it before their merge-base) get none.
 * Hermetic: isolated temp git repo (no global/system config, inherited GIT_* stripped), temp KOVO_STATE_DIR,
 * real script process end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const RADAR = fileURLToPath(new URL('../scripts/merge-train-export-radar.mts', import.meta.url))
const { GIT_DIR: _d, GIT_WORK_TREE: _w, GIT_INDEX_FILE: _i, ...cleanEnv } = process.env
const GIT_ENV = {
  ...cleanEnv,
  GIT_AUTHOR_NAME: 'radar-test',
  GIT_AUTHOR_EMAIL: 'radar@test.local',
  GIT_COMMITTER_NAME: 'radar-test',
  GIT_COMMITTER_EMAIL: 'radar@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const LIB_BEFORE = `export const X = 1
export function Y(): number { return 2 }
export type Keep = { k: number }
export const keep = 3
`
const LIB_AFTER = `export function Y2(): number { return 2 }
export type Keep = { k: number }
export const keep = 3
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-export-radar-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const git = (...args: string[]) =>
    spawnSync('git', args, { cwd: repo, env: GIT_ENV, encoding: 'utf8' }).stdout.trim()
  const write = (files: Record<string, string>, cwd = repo) => {
    for (const [p, text] of Object.entries(files)) {
      mkdirSync(dirname(join(cwd, p)), { recursive: true })
      writeFileSync(join(cwd, p), text)
    }
  }
  const commit = (files: Record<string, string>, msg: string, rm: string[] = []) => {
    write(files)
    if (rm.length) git('rm', '-q', ...rm)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const tsconfig = JSON.stringify({
    compilerOptions: {
      module: 'ESNext',
      moduleResolution: 'bundler',
      allowImportingTsExtensions: true,
    },
  })
  const before = commit(
    {
      'tsconfig.json': tsconfig,
      'src/lib.ts': LIB_BEFORE,
      'src/old.ts': 'export const Gone = 1\n',
      'src/existing.ts': `import { X } from './lib.ts'\nexport const e = X\n`,
    },
    'base',
  )
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', name, before)
    const sha = commit(files, name)
    git('checkout', '-q', 'main')
    return sha
  }
  const shas = {
    // removed export X, via a value import in a test file
    'agents/a': branch('agents/a', {
      'tests/a.test.ts': `import { X } from '../src/lib.ts'\nvoid X\n`,
    }),
    // unaffected: still-exported names + an X import that predates the merge-base
    'agents/b': branch('agents/b', {
      'src/b.ts': `import { keep, type Keep } from './lib.ts'\nexport const k: Keep = { k: keep }\n`,
      'src/existing.ts': `import { X } from './lib.ts'\nexport const e = X + 1\n`,
    }),
    // renamed Y -> Y2 (namespace access, .js extension) + a deleted module (default-less named import)
    'agents/c': branch('agents/c', {
      'src/c.ts': `import * as lib from './lib.js'\nimport { Gone } from './old'\nexport const c = lib.Y() + Gone\n`,
    }),
    // landed already: must never be reported
    'agents/landed': branch('agents/landed', {
      'src/l.ts': `import { X } from './lib.ts'\nvoid X\n`,
    }),
  }
  const after = commit(
    { 'src/lib.ts': LIB_AFTER, 'src/existing.ts': `export const e = 1\n` },
    'remove X, rename Y, delete old.ts',
    ['src/old.ts'],
  )
  const ticket = (b: keyof typeof shas, s: string) => ({ branch: b, sha: shas[b], state: s })
  writeFileSync(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      updatedAt: null,
      entries: [
        ticket('agents/a', 'queued'),
        ticket('agents/b', 'in_flight'),
        ticket('agents/c', 'failed'),
        ticket('agents/landed', 'landed'),
      ],
    }),
  )
  // Live dispatcher worktree with UNCOMMITTED WIP importing the removed export.
  const wt = join(root, 'wt-live')
  git('worktree', 'add', '-q', '-b', 'agents/live', wt, before)
  write(
    {
      'src/wip.ts': `import type { Keep } from './lib.ts'\nimport { X } from './lib.ts'\nvoid X\n`,
    },
    wt,
  )
  writeFileSync(
    join(state, 'worker-registry.json'),
    JSON.stringify({
      workers: {
        live: {
          branch: 'agents/live',
          worktree: wt,
          status: 'running',
          pid: process.pid,
          finishedAt: null,
        },
        dead: { branch: 'agents/dead', worktree: wt, status: 'running', pid: 0, finishedAt: null },
      },
    }),
  )
  return { repo, state, before, after }
}

function runRadar(f: { repo: string; state: string; before: string; after: string }) {
  return spawnSync(
    process.execPath,
    [
      RADAR,
      '--repo',
      f.repo,
      '--before',
      f.before,
      '--after',
      f.after,
      '--branch',
      'agents/landing',
    ],
    {
      cwd: f.repo,
      env: { ...GIT_ENV, KOVO_STATE_DIR: f.state, KOVO_GATE_STATE_DIR: '' },
      encoding: 'utf8',
    },
  )
}

test('export radar: removed / renamed / deleted-module exports flag exactly the in-flight importers', t => {
  const f = fixture(t)
  const r = runRadar(f)
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /^export-radar: removed=3 scanned=4 hits=4 errors=0$/m)
  const log = readFileSync(join(f.state, 'merge-logs', 'export-radar.log'), 'utf8')
    .trim()
    .split('\n')
    .sort()
  assert.deepEqual(log, [
    `EXPORT_RADAR branch=agents/a symbol=src/lib.ts::X removedBy=${f.after}`,
    `EXPORT_RADAR branch=agents/c symbol=src/lib.ts::Y removedBy=${f.after}`,
    `EXPORT_RADAR branch=agents/c symbol=src/old.ts::Gone removedBy=${f.after}`,
    `EXPORT_RADAR branch=agents/live symbol=src/lib.ts::X removedBy=${f.after}`,
  ])
  const recs = readFileSync(join(f.state, 'export-radar.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Record<string, string>)
  assert.equal(recs.length, 4)
  for (const rec of recs) {
    assert.equal(rec.schema, 'kovo.export-radar/v1')
    assert.equal(rec.kind, 'hit')
    assert.equal(rec.removedBy, f.after)
    assert.equal(rec.before, f.before)
  }
  const live = recs.find(x => x.branch === 'agents/live')
  assert.deepEqual([live?.source, live?.importer, live?.name], ['worktree', 'src/wip.ts', 'X'])
  assert.equal(recs.find(x => x.branch === 'agents/a')?.importer, 'tests/a.test.ts')
  assert.ok(
    !recs.some(
      x => x.branch === 'agents/b' || x.branch === 'agents/landed' || x.branch === 'agents/dead',
    ),
  )
})

test('export radar: a landing that removes no export writes nothing; a bad sha is a recorded fatal error', t => {
  const f = fixture(t)
  const quiet = runRadar({ ...f, before: f.after })
  assert.equal(quiet.status, 0, quiet.stderr)
  assert.match(quiet.stdout, /removed=0 scanned=0 hits=0 errors=0/)
  assert.equal(existsSync(join(f.state, 'export-radar.jsonl')), false)

  const bad = runRadar({ ...f, before: 'deadbeef' })
  assert.equal(bad.status, 1)
  const log = readFileSync(join(f.state, 'merge-logs', 'export-radar.log'), 'utf8')
  assert.match(log, /^EXPORT_RADAR_ERROR branch=- removedBy=\S+ reason=git rev-parse .*deadbeef/m)
  const rec = JSON.parse(
    readFileSync(join(f.state, 'export-radar.jsonl'), 'utf8').trim(),
  ) as Record<string, string>
  assert.equal(rec.kind, 'error')
})
