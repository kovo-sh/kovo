/**
 * QA bug-hunt 4763d4c57: a wave that reuses a stream name must not count the OLD stream's landing. Real wave-ledger
 * CLI against a temp git repo: `agents/reuse` landed for an earlier wave (old commit, `Merge agents/reuse` subject,
 * branch ref kept, merge-train MERGED record). A wave registered later with the same stream stays WAVE_PENDING
 * through the stale ref, the old subject, the old train record, and a re-cut zero-commit branch; only fresh work
 * landed after registration completes it, with that work's tip as the landing sha.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/wave-ledger.mts', import.meta.url))
const OLD_DATE = '2020-01-01T00:00:00Z'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitIn(repo: string, date: string | null) {
  return (...args: string[]): string => {
    const dates = date ? { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } : {}
    const r = spawnSync(
      'git',
      ['-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'reuse-test',
          GIT_AUTHOR_EMAIL: 'reuse@example.invalid',
          GIT_COMMITTER_NAME: 'reuse-test',
          GIT_COMMITTER_EMAIL: 'reuse@example.invalid',
          GIT_CONFIG_NOSYSTEM: '1',
          GIT_CONFIG_GLOBAL: '/dev/null',
          ...dates,
        },
      },
    )
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

test('a reused stream name never inherits the old landing (ref, subject, train record, re-cut)', t => {
  const repo = tempDir(t, 'wave-reuse-repo-')
  const stateDir = tempDir(t, 'wave-reuse-state-')
  const old = gitIn(repo, OLD_DATE)
  const now = gitIn(repo, null)
  const syncMain = () => now('update-ref', 'refs/remotes/origin/main', 'main')
  const cli = (...args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, ...args, '--repo', repo], {
      encoding: 'utf8',
      timeout: 20_000,
      env: { ...process.env, KOVO_STATE_DIR: stateDir, KOVO_GATE_STATE_DIR: '' },
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }

  // The earlier wave's `reuse` stream: own commit, merged with the stream subject, ref kept.
  old('init', '-q', '-b', 'main')
  old('commit', '-q', '--allow-empty', '-m', 'root')
  old('checkout', '-q', '-b', 'agents/reuse')
  old('commit', '-q', '--allow-empty', '-m', 'old reuse work')
  const oldTip = old('rev-parse', 'HEAD')
  old('checkout', '-q', 'main')
  old('merge', '-q', '--no-ff', '-m', 'Merge agents/reuse (merge batch)', 'agents/reuse')
  syncMain()
  const entries = [{ branch: 'agents/reuse', sha: oldTip, state: 'landed', status: 'MERGED' }]
  writeFileSync(join(stateDir, 'merge-train-queue.json'), JSON.stringify({ entries }))

  let out = cli('register', '--wave', 'w-new', '--room', 'room-a', '--streams', 'reuse')
  assert.match(out, /^WAVE_REGISTERED w-new/m)
  const pending = 'WAVE_PENDING w-new landed=0/1 room=room-a missing=reuse\n'
  assert.equal(cli('status'), pending, 'stale tip (ancestor of main, old subject, old record)')

  now('branch', '-q', '-D', 'agents/reuse')
  assert.equal(cli('status'), pending, 'ref deleted: the old train record alone is stale')

  now('branch', '-q', 'agents/reuse', 'main')
  assert.equal(cli('status'), pending, 're-cut from main with no own commits')

  // Fresh work on the reused name, landed after registration: the wave completes on THAT tip.
  now('checkout', '-q', 'agents/reuse')
  now('commit', '-q', '--allow-empty', '-m', 'new reuse work')
  const freshTip = now('rev-parse', 'HEAD')
  now('checkout', '-q', 'main')
  assert.equal(cli('status'), pending, 'fresh work not yet on main')
  now('merge', '-q', '--no-ff', '-m', 'integrate', 'agents/reuse')
  syncMain()
  out = cli('check')
  assert.equal(out, `WAVE_COMPLETE w-new room=room-a shas=${freshTip}\n`)
})
