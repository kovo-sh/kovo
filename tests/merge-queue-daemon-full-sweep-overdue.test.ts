/**
 * pmr-ef5296c3a3e7: a landing no full run covered in time is visible. Real process: `merge-queue-daemon.mjs --status`
 * on a temp repo + gate state dir whose `post-merge-full-sweep.jsonl` holds one unsettled `scheduled` row.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))

function statusWithScheduledRow(t: TestContext, ageMs: number, settled = false): string {
  const dir = mkdtempSync(join(tmpdir(), 'mq-sweep-overdue-'))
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
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'landed')
  const sha = git('rev-parse', 'HEAD')
  const at = new Date(Date.now() - ageMs).toISOString()
  const rows = [{ at, sha, event: 'scheduled', base: 'main' }]
  if (settled) rows.push({ at, sha, event: 'passed', logPath: '/dev/null' } as never)
  writeFileSync(
    join(state, 'post-merge-full-sweep.jsonl'),
    rows.map(r => `${JSON.stringify(r)}\n`).join(''),
  )
  const r = spawnSync(process.execPath, [DAEMON, '--status', '--repo', repo], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  return r.stdout
}

test('--status prints FULL_SWEEP_OVERDUE for a 2-hour-old unsettled scheduled row', t => {
  const out = statusWithScheduledRow(t, 2 * 60 * 60_000)
  assert.match(out, /FULL_SWEEP_OVERDUE sha=[0-9a-f]{40} scheduled_at=\S+ age_min=12\d /)
  assert.match(out, /no completed GitHub Verify run on main covers this landing/)
  assert.doesNotMatch(out, /hourly/)
})

test('--status prints nothing for a 30-minute-old unsettled row or a settled 2-hour-old one', t => {
  assert.doesNotMatch(statusWithScheduledRow(t, 30 * 60_000), /FULL_SWEEP_/)
  assert.doesNotMatch(statusWithScheduledRow(t, 2 * 60 * 60_000, true), /FULL_SWEEP_/)
})
