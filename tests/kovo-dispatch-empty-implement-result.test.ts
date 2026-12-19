// Rung-1: an exit-0 `implement` job with zero commits ahead of base (or no branch at all) must fail closed in the
// job-done hook, never report `clean` and unlock merges / DAG dependents. Non-implement modes stay exit 0.
// Real-process: spawns `node scripts/kovo-dispatch.mjs job-done --ctx <file>` against a throwaway git repo.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
    encoding: 'utf8',
  }).trim()

type Job = { stream: string; mode: string; branch: string | null; out?: string | null }

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-empty-impl-'))
  dirs.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const base = git(repo, 'rev-parse', 'HEAD')
  const resultsDir = join(root, 'results')
  mkdirSync(resultsDir)
  const log = join(root, 'job.log')
  writeFileSync(
    log,
    '[kovo-dispatch] RESULT b64=' + Buffer.from('# report\n').toString('base64') + '\n',
  )
  return { root, repo, base, resultsDir, log }
}

function runHook(fx: ReturnType<typeof fixture>, job: Job) {
  const ctxFile = join(fx.root, `${job.stream}.ctx.json`)
  const full = { baseSha: fx.base, localWorktree: null, out: null, autoMerge: false, ...job }
  writeFileSync(
    ctxFile,
    JSON.stringify({ repoRoot: fx.repo, resultsDir: fx.resultsDir, jobs: { [job.stream]: full } }),
  )
  const r = spawnSync(process.execPath, [SCRIPT, 'job-done', '--ctx', ctxFile], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: {
      ...process.env,
      JOB_NAME: job.stream,
      JOB_EXIT: '0',
      JOB_LOG: fx.log,
      JOB_NODE: 'local',
    },
    timeout: 4000,
  })
  assert.equal(r.status, 0, `job-done hook crashed: ${r.stderr}`)
  return JSON.parse(readFileSync(join(fx.resultsDir, `${job.stream}.json`), 'utf8'))
}

describe('kovo-dispatch job-done: empty implement result fails closed', () => {
  it('implement + exit 0 + branch at base (zero commits ahead) -> exit 1 no-commits', () => {
    const fx = fixture()
    git(fx.repo, 'branch', 'agents/empty')
    const res = runHook(fx, { stream: 'empty', mode: 'implement', branch: 'agents/empty' })
    assert.notEqual(res.exit, 0)
    assert.equal(res.detail, 'no-commits')
    assert.equal(res.merge, null)
  })

  it('implement + exit 0 + no branch produced -> exit 1 no-commits', () => {
    const fx = fixture()
    const res = runHook(fx, { stream: 'gone', mode: 'implement', branch: 'agents/gone' })
    assert.notEqual(res.exit, 0)
    assert.equal(res.detail, 'no-commits')
  })

  it('implement + exit 0 + one commit ahead -> stays exit 0 (clean twin)', () => {
    const fx = fixture()
    git(fx.repo, 'checkout', '-q', '-b', 'agents/work')
    writeFileSync(join(fx.repo, 'b.txt'), 'b\n')
    git(fx.repo, 'add', '-A')
    git(fx.repo, 'commit', '-q', '-m', 'work')
    git(fx.repo, 'checkout', '-q', 'main')
    const res = runHook(fx, { stream: 'work', mode: 'implement', branch: 'agents/work' })
    assert.equal(res.exit, 0)
    assert.equal(res.detail, null)
  })

  // QA-03aad72e4: merged-in main commits (and the merge itself) are not worker work.
  const advanceMainAndMergeInto = (fx: ReturnType<typeof fixture>, branch: string) => {
    writeFileSync(join(fx.repo, 'm.txt'), 'main moved\n')
    git(fx.repo, 'add', '-A')
    git(fx.repo, 'commit', '-q', '-m', 'main moves on')
    git(fx.repo, 'checkout', '-q', branch)
    git(fx.repo, 'merge', '-q', '--no-ff', '--no-edit', 'main')
    git(fx.repo, 'checkout', '-q', 'main')
  }

  it('implement + exit 0 + only merges of main past base -> exit 1 no-commits', () => {
    const fx = fixture()
    git(fx.repo, 'branch', 'agents/merge-only')
    advanceMainAndMergeInto(fx, 'agents/merge-only')
    const res = runHook(fx, {
      stream: 'merge-only',
      mode: 'implement',
      branch: 'agents/merge-only',
    })
    assert.notEqual(res.exit, 0)
    assert.equal(res.detail, 'no-commits')
    assert.equal(res.merge, null)
  })

  it('implement + exit 0 + own commit plus a merge of main -> stays exit 0 (clean twin)', () => {
    const fx = fixture()
    git(fx.repo, 'checkout', '-q', '-b', 'agents/own-merge')
    writeFileSync(join(fx.repo, 'b.txt'), 'b\n')
    git(fx.repo, 'add', '-A')
    git(fx.repo, 'commit', '-q', '-m', 'work')
    git(fx.repo, 'checkout', '-q', 'main')
    advanceMainAndMergeInto(fx, 'agents/own-merge')
    const res = runHook(fx, { stream: 'own-merge', mode: 'implement', branch: 'agents/own-merge' })
    assert.equal(res.exit, 0)
    assert.equal(res.detail, null)
  })

  it('research + exit 0 + no commits -> stays exit 0', () => {
    const fx = fixture()
    const out = join(fx.root, 'out', 'r.md')
    const res = runHook(fx, { stream: 'r', mode: 'research', branch: null, out })
    assert.equal(res.exit, 0)
    assert.equal(res.out, out)
    assert.equal(readFileSync(out, 'utf8'), '# report\n')
  })
})
