/**
 * Remote job launch transport (scripts/lib/remote-job-launch.mts, pool-scheduler runRemoteJob / remote-exec).
 * Failure class: the job script carried the base64 brief inside ONE ssh argv string (twice: setsid + fallback
 * branches), so a ~47 KB brief crossed Linux MAX_ARG_STRLEN, ssh never spawned (E2BIG) and the batch log stayed
 * empty with a plain `failed`. Now the script rides ssh stdin, `cmd` becomes a remote file, and every launch fault is
 * reported (exit / signal / stderr tail) and routed as an infra fault (exit 75, fallbackLocal).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(ROOT, rel)).href)) as Record<string, any>
const launch = await load('scripts/lib/remote-job-launch.mts')
const pool = await load('scripts/pool-scheduler.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-launch-test-'): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

/** Local repo + its clone as the fake node's checkout under <remoteHome>/repo. */
function fixture() {
  const root = tmp()
  const local = join(root, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  git(local, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(local, 'README.md'), 'x\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'init')
  const remoteHome = join(root, 'remote-home')
  mkdirSync(remoteHome)
  execFileSync('git', ['clone', '-q', local, join(remoteHome, 'repo')])
  return { root, local, remoteHome }
}

/**
 * PATH-style ssh / scp shims for one fake node: ssh records each argv's byte sizes, then runs the remote command
 * locally (stdin passed through, HOME + KOVO_TMPDIR pinned). `launchFault` makes the job launch ssh (the bootstrap
 * that reads job.sh) fail like an unreachable host, after the preflight ssh succeeded.
 */
function shims(remoteHome: string, { launchFault = false } = {}) {
  const bin = tmp('kovo-launch-bin-')
  const argLog = join(bin, 'ssh-argv.log')
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const fault = launchFault
    ? 'case "$*" in *job.sh*) echo "ssh: connect to host kovo-worker-1 port 22: Connection refused" >&2; exit 255 ;; esac\n'
    : ''
  const remoteEnv = `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))}`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\nfor a in "$@"; do printf '%s\\n' "\${#a}" >> ${JSON.stringify(argLog)}; done\n` +
      `${argLoop}\nshift\n${fault}${remoteEnv} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(join(bin, 'scp'), `#!/usr/bin/env bash\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const maxArg = () => Math.max(...readFileSync(argLog, 'utf8').trim().split('\n').map(Number))
  return { ssh: join(bin, 'ssh'), scp: join(bin, 'scp'), maxArg }
}

/** Real `node scripts/pool-scheduler.mjs remote-exec`, stdout + stderr on one log fd exactly as run-batch wires it. */
function remoteExec(
  t: TestContext,
  f: ReturnType<typeof fixture>,
  sh: ReturnType<typeof shims>,
  cmd: string,
) {
  const log = join(f.root, 'batch.log')
  const fd = openSync(log, 'a', 0o600)
  const env = {
    ...process.env,
    KOVO_SSH_BIN: sh.ssh,
    KOVO_SCP_BIN: sh.scp,
    KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
    KOVO_TMPDIR: join(f.root, 'local-tmp'),
  }
  const args = [
    '--host',
    'kovo-worker-1',
    '--repo',
    f.local,
    '--remote-repo',
    join(f.remoteHome, 'repo'),
  ]
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      join(ROOT, 'scripts/pool-scheduler.mjs'),
      'remote-exec',
      ...args,
      '--job-name',
      'big',
      '--cmd',
      cmd,
    ],
    { env, stdio: ['ignore', fd, fd] },
  )
  closeSync(fd)
  return new Promise<{ code: number | null; log: string }>(res =>
    child.on('close', code => res({ code, log: readFileSync(log, 'utf8') })),
  )
}

describe('remote job launch: the brief never rides an exec argument', () => {
  it('a 60 KB brief launches on a fake remote node with the prompt delivered intact', async t => {
    const f = fixture()
    const sh = shims(f.remoteHome)
    const prompt = `# brief ✓\n${'Ship the prompt by stdin, not argv. '.repeat(1700)}`.slice(
      0,
      60 * 1024,
    )
    const received = join(f.root, 'received.md')
    // The real dispatch shape: the base64 brief sits inside the job command, decoded by the job on the node.
    const b64 = Buffer.from(prompt, 'utf8').toString('base64')
    const cmd = `printf '%s' '${b64}' | base64 -d > ${JSON.stringify(received)}`
    const oldScript = (cmdLen: number) => 2 * cmdLen // pre-fix: the cmd was quoted into the ssh argv twice
    assert.ok(
      oldScript(cmd.length) > launch.EXEC_ARG_MAX_BYTES,
      'this brief overflowed the old transport',
    )
    const { code, log } = await remoteExec(t, f, sh, cmd)
    assert.equal(code, 0, log)
    assert.equal(readFileSync(received, 'utf8'), prompt, 'prompt delivered byte-identical')
    assert.ok(sh.maxArg() < 4096, `ssh argv stays small (max ${sh.maxArg()} bytes)`)
    assert.doesNotMatch(log, /__KOVO_REMOTE_JOB_STARTED__/, 'the launch marker is swallowed')
  })

  it('a launch failure leaves a non-empty batch log naming its cause and exits as an infra fault', async t => {
    const f = fixture()
    const { code, log } = await remoteExec(
      t,
      f,
      shims(f.remoteHome, { launchFault: true }),
      'echo never-runs',
    )
    assert.equal(code, pool.REMOTE_UNREACHABLE_EXIT_CODE, log)
    assert.match(log, /REMOTE_LAUNCH_FAILED host=kovo-worker-1 exit=255 signal=- /)
    assert.match(
      log,
      /detail="remote job @kovo-worker-1: job never launched: exited 255 without a verdict"/,
    )
    assert.match(
      log,
      /stderr_tail="ssh: connect to host kovo-worker-1 port 22: Connection refused"/,
    )
    assert.doesNotMatch(log, /never-runs/)
  })

  it('an ssh spawn error (E2BIG) is reported and routed to fallback, never a silent exit 1', async () => {
    const f = fixture()
    const sh = shims(f.remoteHome)
    let err = ''
    const res = await pool.runRemoteJob({
      host: 'kovo-worker-1',
      cmd: 'true',
      repoDir: f.local,
      remoteRepoDir: join(f.remoteHome, 'repo'),
      env: { ...process.env, KOVO_COMPUTE_POOL: 'local,kovo-worker-1', KOVO_TMPDIR: tmp() },
      stdout: { write: () => true },
      stderr: { write: (c: string | Buffer) => ((err += String(c)), true) },
      deps: {
        sshBin: sh.ssh,
        scpBin: sh.scp,
        spawnStreaming: async () => ({ code: null, error: 'E2BIG' }),
      },
    })
    assert.equal(res.exitCode, pool.REMOTE_UNREACHABLE_EXIT_CODE)
    assert.equal(res.fallbackLocal, true)
    assert.equal(res.reason, 'launch_failed')
    assert.match(err, /REMOTE_LAUNCH_FAILED host=kovo-worker-1 exit=spawn_error:E2BIG /)
    assert.match(err, /spawn failed: E2BIG/)
  })

  it('clean twin: a launched job that fails stays a job failure (no fallback re-run)', async t => {
    const f = fixture()
    const { code, log } = await remoteExec(t, f, shims(f.remoteHome), 'echo job-ran >&2; exit 3')
    assert.equal(code, 3, log)
    assert.match(log, /job-ran/)
    assert.doesNotMatch(log, /REMOTE_LAUNCH_FAILED/)
  })
})

describe('remote job launch primitives', () => {
  it('the bootstrap refuses a truncated job script instead of running it', () => {
    const dir = tmp()
    const marker = join(dir, 'ran')
    const script = `touch ${JSON.stringify(marker)}\n# ${'pad '.repeat(64)}\n`
    const boot = launch.remoteJobBootstrap(dir, script)
    const cut = spawnSync('/bin/sh', ['-c', boot], { input: script.slice(0, 20), encoding: 'utf8' })
    assert.equal(cut.status, 1)
    assert.match(cut.stderr, /job script truncated: 20 of \d+ bytes/)
    assert.throws(() => readFileSync(marker))
    const whole = spawnSync('/bin/sh', ['-c', boot], { input: script, encoding: 'utf8' })
    assert.equal(whole.status, 0, whole.stderr)
    readFileSync(marker)
  })

  it('a started run is conclusive; an unstarted or unspawned one is an infra fault', () => {
    const v = (run: object, started: boolean) => launch.remoteLaunchVerdict(run, started, 'job')
    assert.deepEqual(v({ code: 3 }, true), { kind: 'conclusive', value: 3 })
    assert.equal(v({ code: 0 }, false).kind, 'inconclusive')
    assert.equal(v({ code: 255 }, false).fault, 'no_verdict')
    assert.equal(v({ code: 143 }, false).fault, 'crash')
    assert.equal(v({ code: null, error: 'E2BIG' }, true).fault, 'spawn')
  })

  it('the shared brief limit always fits the single-argv local launch (checked again at plan time)', () => {
    const prompt = '✓'.repeat(Math.floor(kd.MAX_PROMPT_BYTES / 3)) // 3-byte chars at the byte ceiling
    const cmd = kd.buildJobCommand({
      stream: 's',
      mode: 'research',
      model: 'opus',
      baseSha: 'a'.repeat(40),
      localWorktree: null,
      promptB64: Buffer.from(prompt, 'utf8').toString('base64'),
    })
    assert.equal(launch.execArgOverflow('cmd', cmd), null)
    assert.match(
      launch.execArgOverflow('s: launch command', 'x'.repeat(launch.EXEC_ARG_MAX_BYTES)),
      /^s: launch command is 131072 bytes, over the 131071-byte per-argument exec limit/,
    )
  })
})
