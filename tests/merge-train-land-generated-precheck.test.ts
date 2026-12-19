/**
 * Enqueue precheck waives conflicts confined to train-owned generated JSONs (registry rows with
 * `baseReset !== 'none'`): the train resets + rebuilds them on the composed tip. Real temp git repos.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { precheckMerge, PRECHECK_CONFLICT_EXIT } from '../scripts/lib/merge-train-land.mts'
import { TRAIN_OWNED_PATHS } from '../scripts/lib/merge-train-owned-paths.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LAND = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-land.mts')
const TIMINGS = 'scripts/fast-test-timings.json'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

/** main and agents/w both rewrite each of `conflicting`; `agents/w` is checked out last on main's parent. */
function repoWith(conflicting: string[]): string {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-precheck-gen-')))
  roots.push(repo)
  sh(repo, 'init', '-q', '-b', 'main')
  const write = (side: string) => {
    for (const f of [...conflicting, 'base.txt']) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), f === 'base.txt' && side !== 'base' ? 'base\n' : `${side}\n`)
    }
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', side)
  }
  write('base')
  sh(repo, 'checkout', '-q', '-b', 'agents/w')
  if (conflicting.length) write('branch')
  else {
    writeFileSync(join(repo, 'branch-only.txt'), 'b\n')
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', 'branch')
  }
  sh(repo, 'checkout', '-q', 'main')
  if (conflicting.length) write('main')
  return repo
}

describe('merge-train-land enqueue precheck waives train-owned generated JSONs', () => {
  it('the timing seed is train-owned (derived from the registry)', () => {
    assert.ok(TRAIN_OWNED_PATHS.has(TIMINGS))
    assert.ok(TRAIN_OWNED_PATHS.has('scripts/kernel-manifest.json'))
    assert.ok(!TRAIN_OWNED_PATHS.has('scripts/evidence-binding-baseline.json'))
  })

  it('a union-regen row (divergent scalar stays a buildTip conflict) is never waived', () => {
    const UNWIRED = 'scripts/unwired-baseline.json'
    assert.ok(!TRAIN_OWNED_PATHS.has(UNWIRED))
    assert.deepEqual(precheckMerge(repoWith([TIMINGS, UNWIRED]), 'agents/w'), {
      kind: 'conflict',
      files: [UNWIRED],
    })
  })

  it('a timings-only conflict is clean_generated_only, naming the waived file', () => {
    const repo = repoWith([TIMINGS])
    assert.deepEqual(precheckMerge(repo, 'agents/w'), {
      kind: 'clean_generated_only',
      files: [TIMINGS],
    })
  })

  it('timings + a source conflict: the real CLI reports only the source file and never enqueues', () => {
    const repo = repoWith([TIMINGS, 'src/a.ts'])
    assert.deepEqual(precheckMerge(repo, 'agents/w'), { kind: 'conflict', files: ['src/a.ts'] })
    const r = spawnSync(process.execPath, [LAND, 'agents/w', '--json'], {
      cwd: repo,
      encoding: 'utf8',
      env: { PATH: process.env.PATH, HOME: repo },
      timeout: 20_000,
    })
    assert.equal(r.status, PRECHECK_CONFLICT_EXIT, r.stderr)
    const summary = JSON.parse(r.stdout)
    assert.equal(summary.status, 'PRECHECK_CONFLICT')
    assert.deepEqual(summary.files, ['src/a.ts'])
  })

  it('no generated files: a clean branch stays clean, a source conflict stays a conflict', () => {
    assert.deepEqual(precheckMerge(repoWith([]), 'agents/w'), { kind: 'clean' })
    assert.deepEqual(precheckMerge(repoWith(['src/b.ts']), 'agents/w'), {
      kind: 'conflict',
      files: ['src/b.ts'],
    })
  })
})
