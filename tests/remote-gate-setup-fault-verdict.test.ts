/**
 * QA shift-left n17: a remote-gate setup fault (a corrupt bundle under `set -eu`, git exit 128) happens before the
 * gate ever runs, so it is no verdict: exit 75 + fallbackLocal (`gate_infra_setup`), never a conclusive
 * `gate_failed`. Real process: `pool-scheduler.mjs remote-gate` end to end, with `ssh` / `scp` PATH shims
 * (KOVO_SSH_BIN / KOVO_SCP_BIN) that run the "remote" side on this host; the scp shim corrupts the uploaded bundle.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'

function sandbox(t: TestContext, gateCmd: string, corruptBundle: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'remote-gate-setup-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'a.txt'), 'base\n')
  git(local, 'add', '-A')
  git(local, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base')
  const base = git(local, 'rev-parse', 'HEAD')
  // The "remote" checkout holds main only: the candidate commit must ride in the bundle.
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  writeFileSync(join(local, 'b.txt'), 'candidate\n')
  git(local, 'add', '-A')
  git(local, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'candidate')
  const sha = git(local, 'rev-parse', 'HEAD')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // ssh <opts> -- <host> <cmd>: run <cmd> here (stdin passes through for `sh -s`).
  const ssh = join(bin, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift 2\nexec sh -c "$*"\n')
  // scp <opts> -- <src> <dst>: strip `host:`; with `corruptBundle` an uploaded in.bundle arrives corrupt.
  const scp = join(bin, 'scp')
  writeFileSync(
    scp,
    [
      '#!/bin/sh',
      'while [ "$1" != -- ]; do shift; done',
      'shift',
      `src=\${1#${NODE}:}; dst=\${2#${NODE}:}`,
      ...(corruptBundle
        ? ['case "$dst" in */in.bundle) printf "not a git bundle\\n" > "$dst"; exit 0 ;; esac']
        : []),
      'exec cp "$src" "$dst"',
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  }
  delete env.NODE_TEST_CONTEXT
  const run = () =>
    spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/pool-scheduler.mjs'),
        'remote-gate',
        '--host',
        NODE,
        '--node-name',
        NODE,
        '--sha',
        sha,
        '--base-sha',
        base,
        '--gate-cmd',
        gateCmd,
        '--json',
      ],
      { cwd: local, env, encoding: 'utf8' },
    )
  return { run }
}

const lastJson = (stdout: string) =>
  JSON.parse(stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>

test('real process: a corrupt bundle (setup fault under set -eu) is exit 75 no-verdict, never gate_failed', t => {
  const r = sandbox(t, 'true', true).run()
  const out = lastJson(r.stdout)
  assert.match(r.stderr, /REMOTE_GATE_SETUP_FAULT run=\S+ rc=\d+/, r.stderr)
  assert.equal(out.reason, 'gate_infra_setup', `${r.stdout}\n${r.stderr}`)
  assert.equal(out.fallbackLocal, true)
  assert.equal(out.exitCode, 75)
  assert.equal(r.status, 75, r.stderr)
})

test('real process: a gate that ran and failed stays gate_failed, even when it prints a forged setup marker', t => {
  const forged = 'echo "REMOTE_GATE_SETUP_FAULT run=forged rc=128" >&2; exit 3'
  const r = sandbox(t, forged, false).run()
  const out = lastJson(r.stdout)
  assert.equal(out.reason, 'gate_failed', `${r.stdout}\n${r.stderr}`)
  assert.equal(out.exitCode, 3)
  assert.equal(out.fallbackLocal, false)
})
