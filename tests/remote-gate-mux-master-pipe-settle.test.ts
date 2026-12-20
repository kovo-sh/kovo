/**
 * A muxed ssh / scp that starts a fresh ControlPersist master hands that long-lived master its stdio. The remote
 * gate's post-gate calls (tsc pull-back scp, removeRemoteTmp ssh) must settle when the ssh client EXITS, not when the
 * master finally releases the pipes (up to ControlPersist seconds later).
 *
 * The `ssh` shim below is a real process: it forks a "master" (`sleep`) that keeps the inherited pipes open, writes
 * its own stdout / stderr text, and exits with the requested code.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { execFileExitSettled, execFilePromise } from '../scripts/lib/pool-remote-run.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { runRemoteGate } from '../scripts/pool-scheduler.mjs'

const dir = mkdtempSync(join(resolveKovoTmpDir(), 'mux-master-pipe-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ssh = join(dir, 'ssh')
writeFileSync(
  ssh,
  [
    '#!/bin/sh',
    // The fresh master: inherits stderr (and, in the second shape, stdout too) and outlives the client.
    'if [ "$HOLD" = both ]; then sleep 30 & else sleep 30 >/dev/null & fi',
    'echo "master=$!"',
    'echo "$!" > "$PIDFILE"',
    'echo "scp: /remote/tsc.tsbuildinfo: No such file or directory" >&2',
    'exit "$CODE"',
  ].join('\n'),
)
chmodSync(ssh, 0o755)

const masterPid = (stdout: string) => Number(/master=(\d+)/.exec(stdout)?.[1])
const readPid = (f: string) => (existsSync(f) ? readFileSync(f, 'utf8').trim() : '')
const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

for (const hold of ['stderr', 'both'] as const) {
  test(`settles on client exit while a forked master still holds ${hold}; keeps the command's own error text`, async () => {
    const env = { ...process.env, HOLD: hold, CODE: '1', PIDFILE: join(dir, `${hold}.pid`) }
    let twinSettled = false
    const twinEnv = { ...env, PIDFILE: join(dir, `${hold}-twin.pid`) }
    const twin = execFilePromise(ssh, ['host', 'true'], { env: twinEnv }).then(
      r => ((twinSettled = true), r),
    )
    const r = await execFileExitSettled(ssh, ['host', 'true'], { env })
    assert.equal(r.code, 1)
    assert.equal(r.error, '1')
    assert.match(r.stderr, /No such file or directory/)
    const pid = masterPid(r.stdout)
    assert.ok(alive(pid), 'the forked master still holds the pipes')
    assert.equal(twinSettled, false, 'clean twin: plain execFile waits on the master-held pipe')
    process.kill(pid, 'SIGTERM')
    // Release the twin's own master (pid file written before the client exited), then the twin settles too.
    let twinPid = Number.NaN
    while (!(twinPid > 0)) {
      await new Promise(res => setImmediate(res))
      twinPid = Number(readPid(twinEnv.PIDFILE))
    }
    process.kill(twinPid, 'SIGTERM')
    const t = await twin
    assert.equal(t.code, 1)
  })
}

test('a clean exit settles with code 0 and the full stdout', async () => {
  const env = { ...process.env, HOLD: 'stderr', CODE: '0', PIDFILE: join(dir, 'clean.pid') }
  const r = await execFileExitSettled(ssh, [], { env })
  assert.equal(r.code, 0)
  assert.equal(r.error, undefined)
  assert.match(r.stdout, /^master=\d+\n$/)
  process.kill(masterPid(r.stdout), 'SIGTERM')
})

test('an unspawnable binary surfaces its errno', async () => {
  const r = await execFileExitSettled(join(dir, 'missing-ssh'), [])
  assert.equal(r.code, null)
  assert.equal(r.error, 'ENOENT')
})

test('runRemoteGate: a failed muxed scp and the cleanup ssh settle while their fresh masters hold stderr', async () => {
  // Every muxed ssh / scp starts a fresh "master" holding stderr (a ControlPersist master that idled out earlier).
  const log = join(dir, 'gate-masters.log')
  const calls = join(dir, 'gate-calls.log')
  const shim = (name: string, tail: string[]) => {
    const bin = join(dir, `gate-${name}`)
    const lines = [
      '#!/bin/sh',
      `echo "${name} $*" >> "${calls}"`,
      'sleep 30 >/dev/null &',
      `echo "$!" >> "${log}"`,
    ]
    writeFileSync(bin, [...lines, ...tail].join('\n'))
    chmodSync(bin, 0o755)
    return bin
  }
  const sshBin = shim('ssh', ['exit 0'])
  const scpBin = shim('scp', ['echo "scp: remote dir: Permission denied" >&2', 'exit 1'])
  const list = join(dir, 'shard-files.txt')
  writeFileSync(list, 'tests/a.test.ts\n')
  const home = mkdtempSync(join(dir, 'home-'))
  const sha = 'a'.repeat(40)
  const preflight = `__KOVO_PREFLIGHT__=OK 1 0 ${sha} /tmp/kovo-remote-XYZ boot-1`
  try {
    const r = await runRemoteGate({
      host: 'node-a',
      sha,
      gateCmd: 'bash scripts/worker-gate.sh --shard 2/3',
      shardFilesFrom: list,
      env: { ...process.env, HOME: home, KOVO_SSH_BIN: sshBin, KOVO_SCP_BIN: scpBin },
      stdout: null,
      stderr: null,
      deps: {
        loadPool: () => [],
        sshExec: async () => ({ code: 0, stdout: `${preflight}\n` }),
      },
    })
    assert.equal(r.reason, 'shard_files_scp_failed')
    assert.match(String(r.error), /Permission denied/, 'the muxed scp keeps its own error text')
    const ran = readFileSync(calls, 'utf8')
    assert.match(ran, /^scp .*ControlPersist=/m, 'the shard-list scp rode the shared mux')
    assert.match(ran, /^ssh .*rm -rf/m, 'the remote temp dir cleanup ssh ran')
    const masters = readFileSync(log, 'utf8').trim().split('\n').map(Number)
    assert.equal(masters.length, 2)
    assert.ok(masters.every(alive), 'the gate settled while both fresh masters still hold stderr')
  } finally {
    for (const pid of readPid(log)
      .split('\n')
      .map(Number)
      .filter(p => p > 0))
      if (alive(pid)) process.kill(pid, 'SIGTERM')
  }
})
