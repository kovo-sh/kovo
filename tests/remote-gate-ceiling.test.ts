/**
 * Merge-gate hang (2026-12-13, kovo-worker-4): a remote gate whose fast-test batch blocked in a sync wait ran for 11+
 * minutes; nothing bounded `pool-scheduler remote-gate`, and killing the local ssh would have orphaned the remote tree.
 * The registered wall-clock ceiling (MERGE_GATE_HANG_BUDGETS.remoteGateWallMs, lowered here through its env key)
 * SIGKILLs the remote gate's whole process tree by pid over a second ssh, including a child in its own session that
 * ignores SIGTERM, and the run is an infra fault (exit 75, inconclusive), never a verdict.
 *
 * Real processes only: the pool-scheduler remote-gate CLI over PATH ssh / scp shims that run the "remote" side locally.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import {
  buildRemoteTreeKillScript,
  remoteGateRunLines,
} from '../scripts/lib/remote-gate-ceiling.mts'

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
  const d = mkdtempSync(join(tmpdir(), `kovo-gate-ceiling-${tag}-`))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV }).trim()

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    assert.equal((err as NodeJS.ErrnoException).code, 'ESRCH')
    return false
  }
}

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

test('remote-gate wall-clock ceiling SIGKILLs the orphan-prone remote tree by pid and exits 75 (no verdict)', t => {
  const local = scratch(t, 'local')
  const remoteHome = scratch(t, 'home')
  const state = scratch(t, 'state')
  const pids = scratch(t, 'pids')
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'hello\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'init')
  const sha = git(local, 'rev-parse', 'HEAD')
  const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(remoteRepo), { recursive: true })
  execFileSync('git', ['clone', '--quiet', local, remoteRepo], { env: GIT_ENV })
  // The hung gate: a plain child, plus a grandchild in its OWN session that ignores SIGTERM (a group kill of the
  // gate never reaches it; only the by-pid tree kill does), then the gate blocks.
  const gate = join(pids, 'gate.sh')
  writeFileSync(
    gate,
    [
      `D=${JSON.stringify(pids)}`,
      'sleep 300 & echo $! > "$D/child.pid"',
      `setsid sh -c 'trap "" TERM; sleep 300 & echo $! > "$1/grandchild.pid"; wait' _ "$D" &`,
      'echo $$ > "$D/gate.pid"',
      'wait',
    ].join('\n'),
  )
  const { ssh, scp } = shims(t, remoteHome)
  const t0 = Date.now()
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts/pool-scheduler.mjs'),
      'remote-gate',
      '--host',
      'kovo-worker-1',
      '--repo',
      local,
      '--remote-repo',
      '~/guardian-lab/repo',
      '--sha',
      sha,
      '--gate-cmd',
      `bash ${gate}`,
      '--json',
    ],
    {
      encoding: 'utf8',
      timeout: 25_000,
      env: {
        ...GIT_ENV,
        KOVO_SSH_BIN: ssh,
        KOVO_SCP_BIN: scp,
        KOVO_STATE_DIR: state,
        KOVO_TMPDIR: state,
        KOVO_REMOTE_GATE_WALL_MS: '4000',
        KOVO_REMOTE_GATE_KILL_GRACE_MS: '3000',
      },
    },
  )
  const ms = Date.now() - t0
  const res = JSON.parse(r.stdout.trim().split('\n').pop() || '{}') as Record<string, unknown>
  assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
  assert.equal(res.ok, false)
  assert.equal(res.fallbackLocal, true)
  assert.equal(res.reason, 'gate_infra_timeout')
  assert.match(
    String(res.error),
    /wall-clock ceiling 4000ms .*remote process tree SIGKILLed \(no verdict\)/,
  )
  assert.match(r.stderr, /REMOTE_GATE_CEILING host=kovo-worker-1 wall_ms=4000/)
  assert.match(r.stderr, /kovo-gate-ceiling: SIGKILLed \d+ remote process\(es\) under gate pid \d+/)
  checkPerfBudget({ file: import.meta.filename, name: 'ceiling-kill', ms: ms, budgetMs: 15_000 })
  for (const name of ['gate', 'child', 'grandchild']) {
    const file = join(pids, `${name}.pid`)
    assert.ok(existsSync(file), `${name} never started`)
    assert.equal(alive(Number(readFileSync(file, 'utf8'))), false, `${name} survived the ceiling`)
  }
})

test('the gate pid is dropped once the gate exits, and the kill script refuses unsafe temp paths', () => {
  const lines = remoteGateRunLines('true')
  const wait = lines.indexOf('wait "$CMD_PID"')
  assert.ok(wait > 0 && lines.findIndex(l => l.includes('rm -f "$REMOTE_TMP/gate.pid"')) > wait)
  assert.match(
    buildRemoteTreeKillScript('/tmp/kovo-remote-x1'),
    /'\/tmp\/kovo-remote-x1\/gate\.pid'/,
  )
  assert.throws(() => buildRemoteTreeKillScript('/tmp/a/../b'), /invalid remote tmp dir/)
  assert.throws(() => buildRemoteTreeKillScript("/tmp/x'; rm -rf ~"), /invalid remote tmp dir/)
})
