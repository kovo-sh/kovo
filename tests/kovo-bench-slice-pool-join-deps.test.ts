/**
 * pmr-4458389ae0da: scripts/lib/kovo-bench-slice.sh is the LAST command of scripts/pool-join.sh's `deps` remote step
 * (`set -e` script), so its exit status is the step's rc, and remote_step aborts the join on any rc != 0. An
 * unreachable user systemd bus (`systemctl --user daemon-reload` failing over SSH) must stay non-fatal: the helper
 * exits 0 with `daemon_reload=failed` plus the bench_slice/changed/gate_floor keys pool-join's BENCH_SLICE emit and
 * WARN arm read. Spawns the real helper inside a `set -e` deps-shaped script against a temp HOME + failing shim.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(REPO_ROOT, 'scripts/lib/kovo-bench-slice.sh')

test('pool-join deps step: the helper keeps a failed daemon-reload non-fatal and still emits every key', t => {
  // The helper is still the deps step's final command, so its exit status is the step's rc.
  const poolJoin = readFileSync(join(REPO_ROOT, 'scripts/pool-join.sh'), 'utf8')
  assert.match(poolJoin, /bash scripts\/lib\/kovo-bench-slice\.sh'\nremote_step deps "\$DEPS_SH"/)

  const root = mkdtempSync(join(tmpdir(), 'kovo-bench-slice-deps-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  mkdirSync(bin, { recursive: true })
  mkdirSync(home)
  writeFileSync(join(bin, 'systemctl'), '#!/bin/sh\necho "Failed to connect to bus" >&2\nexit 1\n')
  chmodSync(join(bin, 'systemctl'), 0o755)
  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    XDG_RUNTIME_DIR: join(root, 'run'),
  }
  const deps = `set -e\necho worker_hash=stub\nbash ${JSON.stringify(HELPER)}`
  const r = spawnSync('bash', ['-c', deps], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout: 15_000,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /^daemon_reload=failed$/m)
  assert.match(r.stdout, /^bench_slice=kovo-bench\.slice$/m)
  assert.match(r.stdout, /^changed=\d+$/m)
  assert.match(r.stdout, /^gate_floor=\S+$/m)
  assert.match(r.stderr, /daemon-reload failed; the next run retries it/)
})
