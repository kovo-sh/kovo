/**
 * pmr-ef5296c3a3e7: the hourly post-merge full-sweep trigger is tracked in the repo. Real process: the installer
 * (--dry-run, and a real install against a `systemctl` PATH shim) and then the runner CLI launched with the exact
 * ExecStart argv the unit carries, so the unit can never drift from the flags `post-merge-full-sweep.mts run` parses.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const INSTALLER = join(ROOT, 'scripts/install-merge-hourly-sweep-timer.sh')

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'hourly-sweep-timer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  const bin = join(dir, 'bin')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  mkdirSync(bin)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    HOME: dir,
    XDG_CONFIG_HOME: join(dir, 'config'),
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POST_MERGE_SWEEP_CMD: 'true',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    PATH: `${bin}:${process.env.PATH}`,
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts/lib/post-merge-full-sweep.mts'), '')
  git('add', '-A')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base')
  return { dir, repo, state, bin, env }
}

/** `ExecStart=<node> <script> <args…>` -> its argv (the unit never quotes: no path in it holds a space). */
function execStart(unit: string): string[] {
  const line = unit.split('\n').find(l => l.startsWith('ExecStart='))
  assert.ok(line, unit)
  return line.slice('ExecStart='.length).split(' ')
}

test('dry-run prints hourly units whose ExecStart the real runner CLI accepts', t => {
  const f = fixture(t)
  const r = spawnSync('bash', [INSTALLER, '--dry-run', '--repo', f.repo], {
    env: f.env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const out = r.stdout
  for (const want of [
    'OnCalendar=hourly',
    'RandomizedDelaySec=60',
    'Persistent=true',
    'Type=oneshot',
  ]) {
    assert.ok(out.includes(`\n${want}\n`), want)
  }
  for (const want of ['TimeoutStartSec=3000', 'Nice=5', `WorkingDirectory=${f.repo}`])
    assert.ok(out.includes(want), want)
  assert.ok(
    out.includes('--- would run: systemctl --user enable --now kovo-merge-hourly-sweep.timer'),
    out,
  )
  const argv = execStart(out)
  assert.deepEqual(argv.slice(1), [
    'scripts/lib/post-merge-full-sweep.mts',
    'run',
    '--repo',
    f.repo,
    '--base',
    'main',
    '--state-dir',
    f.state,
  ])
  // Same argv, the real runner (this checkout's copy): parses every flag, finds nothing owed, exits 0.
  const run = spawnSync(argv[0]!, argv.slice(1), { cwd: ROOT, env: f.env, encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stderr, /POST_MERGE_FULL_SWEEP_DONE outcome=idle/)
})

test('install writes both units idempotently and enables the timer through systemctl --user', t => {
  const f = fixture(t)
  const calls = join(f.dir, 'systemctl.calls')
  writeFileSync(
    join(f.bin, 'systemctl'),
    `#!/usr/bin/env bash\necho "$*" >> ${JSON.stringify(calls)}\n`,
  )
  chmodSync(join(f.bin, 'systemctl'), 0o755)
  for (let i = 0; i < 2; i++) {
    const r = spawnSync('bash', [INSTALLER, '--repo', f.repo], { env: f.env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /install-merge-hourly-sweep-timer: PASS/)
  }
  const unitDir = join(f.dir, 'config/systemd/user')
  const timer = readFileSync(join(unitDir, 'kovo-merge-hourly-sweep.timer'), 'utf8')
  assert.match(timer, /^OnCalendar=hourly$/m)
  assert.match(timer, /^Unit=kovo-merge-hourly-sweep\.service$/m)
  const service = readFileSync(join(unitDir, 'kovo-merge-hourly-sweep.service'), 'utf8')
  assert.equal(service.split('\n').filter(l => l.startsWith('ExecStart=')).length, 1)
  assert.match(service, /post-merge-full-sweep\.mts run --repo /)
  assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), [
    '--user daemon-reload',
    '--user enable --now kovo-merge-hourly-sweep.timer',
    '--user daemon-reload',
    '--user enable --now kovo-merge-hourly-sweep.timer',
  ])
})
