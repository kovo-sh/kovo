/**
 * Bug-hunt 9f2b16c94 (merge ops, item 3): worker-gate.sh exits 75 for an INFRA_FAULT (e.g. GATE-SCRATCH-ROOT:
 * a stray $HOME/.git) -- no verdict, retry elsewhere. `pool-scheduler remote-gate` used to rewrite that 75 to
 * 1 / gate_failed, and merge-batch's local gate read a local 75 (or a killed gate) as a plain failure, so the
 * infra fault was blamed on the branch (GATE_FAILED -> orphan repair dispatches).
 *
 * Real processes only: the pool-scheduler remote-gate CLI over PATH ssh / scp shims (zero network), and the
 * merge-batch CLI running its local gate command. Clean twins: a gate that really fails stays a failure.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'gate-test',
  GIT_AUTHOR_EMAIL: 'gate@test.local',
  GIT_COMMITTER_NAME: 'gate-test',
  GIT_COMMITTER_EMAIL: 'gate@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function scratch(t: TestContext, tag: string): string {
  const d = mkdtempSync(join(tmpdir(), `kovo-gate-fault-${tag}-`))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV }).trim()

/** ssh / scp shims that run the remote side locally with HOME=<remoteHome>. */
function shims(t: TestContext, remoteHome: string): { ssh: string; scp: string } {
  const bin = scratch(t, 'bin')
  const skipOpts = `while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done`
  const ssh = join(bin, 'fake-ssh')
  const scp = join(bin, 'fake-scp')
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash\nset -euo pipefail\n${skipOpts}\nshift\nHOME=${JSON.stringify(remoteHome)} /bin/sh -c "$*"\n`,
  )
  writeFileSync(
    scp,
    `#!/usr/bin/env bash\nset -euo pipefail\n${skipOpts}\ncp "\${1#*:}" "\${2#*:}"\n`,
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  return { ssh, scp }
}

function remoteGate(t: TestContext, gateCmd: string) {
  const local = scratch(t, 'local')
  const remoteHome = scratch(t, 'home')
  const state = scratch(t, 'state')
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'hello\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'init')
  const sha = git(local, 'rev-parse', 'HEAD')
  const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(remoteRepo), { recursive: true })
  execFileSync('git', ['clone', '--quiet', local, remoteRepo], { env: GIT_ENV })
  const { ssh, scp } = shims(t, remoteHome)
  const args = [
    'remote-gate',
    '--host',
    'kovo-worker-1',
    '--repo',
    local,
    '--remote-repo',
    '~/guardian-lab/repo',
  ]
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts/pool-scheduler.mjs'),
      ...args,
      '--sha',
      sha,
      '--gate-cmd',
      gateCmd,
      '--json',
    ],
    {
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_SSH_BIN: ssh,
        KOVO_SCP_BIN: scp,
        KOVO_STATE_DIR: state,
        KOVO_TMPDIR: state,
      },
    },
  )
  const res = JSON.parse(r.stdout.trim().split('\n').pop() || '{}') as Record<string, unknown>
  return { rc: r.status, res, stderr: r.stderr }
}

test('remote-gate: worker-gate exit 75 stays 75 (no verdict, fallbackLocal); a real failure stays a failure', t => {
  const fault = remoteGate(t, 'echo "worker-gate: INFRA_FAULT setup" >&2; exit 75')
  assert.equal(fault.rc, INFRA_FAULT_EXIT, fault.stderr)
  assert.deepEqual(
    [fault.res.ok, fault.res.fallbackLocal, fault.res.reason],
    [false, true, 'gate_infra_setup'],
  )
  const failed = remoteGate(t, 'exit 7')
  assert.equal(failed.rc, 7, failed.stderr)
  assert.deepEqual(
    [failed.res.ok, failed.res.fallbackLocal, failed.res.reason],
    [false, false, 'gate_failed'],
  )
})

function localGate(t: TestContext, gateCmd: string) {
  const repo = scratch(t, 'repo')
  const state = scratch(t, 'mbstate')
  git(repo, 'init', '-q', '-b', 'main')
  const manifest = readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), manifest)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  git(repo, 'checkout', '-q', '-b', 'b1')
  writeFileSync(join(repo, 'b1.txt'), '1\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'b1')
  git(repo, 'checkout', '-q', 'main')
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts/merge-batch.mjs'),
      'b1',
      '--remote-gate',
      'off',
      '--dry-run',
      '--json',
    ],
    {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_TMPDIR: state,
        KOVO_STATE_DIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_BATCH_GATE_CMD: gateCmd,
        KOVO_NO_OPUS_REVIEW: '1',
        KOVO_POOL_OFF: '1',
      },
    },
  )
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, `${parsed.ok ? '' : parsed.reason}\n${r.stderr}`)
  return parsed.value.results[0]!
}

test('local gate: exit 75 or a killed gate is GATE_UNAVAILABLE, never blamed; a real failure is GATE_FAILED', t => {
  const fault = localGate(t, 'exit 75')
  assert.equal(fault.status, 'GATE_UNAVAILABLE', JSON.stringify(fault))
  assert.match(fault.note ?? '', /exit 75 \(infra fault, no verdict/)
  const killed = localGate(t, 'kill -KILL $$')
  assert.equal(killed.status, 'GATE_UNAVAILABLE', JSON.stringify(killed))
  assert.match(killed.note ?? '', /killed by SIG(KILL|#9)/)
  assert.equal(localGate(t, 'exit 1').status, 'GATE_FAILED')
})
