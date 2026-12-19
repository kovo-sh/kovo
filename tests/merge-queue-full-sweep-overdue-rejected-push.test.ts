/**
 * QA f13de8358: a tip ledgered `scheduled` at the --push `prepare` stage whose push origin rejected never reached the
 * base, so it owes no sweep. Real process: `merge-queue-daemon.mjs --status` on a temp repo whose 2-hour-old
 * scheduled row names a commit off `main` (rejected push) vs. one on `main` (landed).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))

function status(t: TestContext, landed: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), 'mq-sweep-rejected-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string) =>
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', msg)
  git('init', '-q', '-b', 'main')
  commit('base')
  git('checkout', '-q', '-b', 'prepared')
  commit('prepared tip')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  if (landed) git('merge', '-q', '--ff-only', 'prepared')
  const at = new Date(Date.now() - 2 * 60 * 60_000).toISOString()
  writeFileSync(
    join(state, 'post-merge-full-sweep.jsonl'),
    `${JSON.stringify({ at, sha: tip, event: 'scheduled', base: 'main' })}\n`,
  )
  const r = spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  return r.stdout
}

test('--status prints nothing for a scheduled tip whose push was rejected (not on the base)', t => {
  assert.doesNotMatch(status(t, false), /FULL_SWEEP_/)
})

test('--status still prints FULL_SWEEP_OVERDUE once that tip is on the base', t => {
  assert.match(status(t, true), /FULL_SWEEP_OVERDUE sha=[0-9a-f]{40} /)
})
