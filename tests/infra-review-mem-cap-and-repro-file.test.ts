/**
 * No child of a kernel review can take the host's memory: a reviewer's inline script once grew to 53 GB of RAM and
 * 23 GB of swap. The brief asks for scripts in files, and the agy session, the host repro gate and each repro run under
 * the worker memory cap, and so does the session's launcher, whose checkout may predate the cap. Real processes; `systemd-run` / `systemctl` are PATH shims that log their arguments, so no
 * scope is created on this host.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir, totalmem } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runAgyWorker } from '../scripts/lib/dispatch-agy.mts'
import { resolveDispatchMemCapConfig } from '../scripts/lib/dispatch-worker-options.mts'
import { reproScriptLines } from '../scripts/lib/kernel-review-prompts.mts'
import { gateSessionFindings } from '../scripts/lib/kernel-review-repro-gate-cli.mts'
import { buildKernelReviewPrompt } from '../scripts/lib/kovo-dispatch-kernel-review-brief.mts'
import { runReviewerSession } from '../scripts/lib/kovo-dispatch-kernel-review-session.mts'
import { runRemoteSession } from '../scripts/lib/post-job-remote-session.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const RUNNER = join(ROOT, 'scripts/lib/kernel-review-dispatch-process.mts')
const LINUX = { skip: process.platform === 'linux' ? false : 'systemd scopes exist on Linux only' }
const GIB = 1024 ** 3

type Manager = 'usable' | 'refuses-scopes' | 'absent'

/** A host whose user manager is `manager`; `result` is what systemd says of every finished scope. */
function host(t: TestContext, manager: Manager, result = 'success') {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'review-mem-cap-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
  mkdirSync(bin)
  writeFileSync(log, '')
  const script = (path: string, body: string) => {
    writeFileSync(path, `#!/bin/bash\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }
  const refuse = manager === 'refuses-scopes' ? 'echo "scope refused" >&2; exit 1' : ''
  script(
    join(bin, 'systemd-run'),
    `[ "$1" = --version ] && exit 0
printf '%s\\n' "$(printf '%s ' "$@" | head -c 700 | tr '\\n' ' ')" >> '${log}'
${refuse}
while [ "$1" != -- ]; do case "$1" in --setenv=*) export "\${1#--setenv=}";; esac; shift; done
shift; exec "$@"`,
  )
  const show = `echo MemoryMax=infinity; echo Result=${result}; echo ActiveState=failed`
  script(join(bin, 'systemctl'), manager === 'absent' ? 'exit 1' : show)
  const env: Record<string, string> = {
    ...hermeticHostEnv(dir),
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_WORKER_MEM_CAP: '1',
    KOVO_WORKER_MEM_MAX: '8G',
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] }),
    KOVO_ALLOW_LOCAL_HEAVY: '1',
  }
  delete env.NODE_OPTIONS
  /** The scopes that ran a command (not the `true` probes). */
  const scopes = () =>
    readFileSync(log, 'utf8')
      .split('\n')
      .filter(l => l && !l.includes('-- true'))
  return { dir, env, script, scopes }
}

const heapMb = (options: string): number =>
  Number(/--max-old-space-size=(\d+)/.exec(options)?.[1] ?? Number.NaN)

function assertCapped(scope: string | undefined): void {
  assert.ok(scope, 'the command ran in a scope')
  for (const arg of [`MemoryMax=${8 * GIB} `, 'MemorySwapMax=0 ', '--expand-environment=no '])
    assert.ok(scope.includes(arg), `${arg} in ${scope}`)
}

/** `runProcess` in a process of its own, as in the gate child; its result, or a failure if it hangs. */
function runInHost(env: NodeJS.ProcessEnv, dir: string, source: string, childEnv: object) {
  const file = join(dir, 'repro.mjs')
  writeFileSync(file, source)
  const driver = join(dir, 'driver.mjs')
  writeFileSync(
    driver,
    `import { runProcess } from ${JSON.stringify(RUNNER)}
const env = { PATH: process.env.PATH, ...${JSON.stringify(childEnv)} }
const opts = { env, timeoutMs: 20000, processGroup: true }
console.log(JSON.stringify(await runProcess(process.execPath, [${JSON.stringify(file)}], opts)))`,
  )
  const r = spawnSync(process.execPath, [driver], { env, encoding: 'utf8', timeout: 40_000 })
  assert.equal(r.status, 0, r.stderr)
  return { stderr: r.stderr, result: JSON.parse(r.stdout) }
}

test('the kernel reviewer is told to write its scripts to files, never inline in a shell command', () => {
  const prompt = buildKernelReviewPrompt({
    stream: 'sample',
    branch: 'agents/sample',
    kernelFiles: ['src/server/kernel/x.ts'],
    fixesTrailers: [],
    worktree: '/nonexistent',
  })
  for (const text of [reproScriptLines('the merge-base').join('\n'), prompt]) {
    const flat = text.replace(/\s+/g, ' ')
    assert.match(flat, /ALWAYS write a script you run yourself to a file first/)
    assert.match(flat, /\$KOVO_SCRATCH/)
    assert.match(flat, /NEVER pass its source inline in a shell command \(`node -e`/)
  }
})

test('an agy session runs in a capped scope and gets its prompt verbatim', LINUX, async t => {
  const h = host(t, 'usable')
  const said = join(h.dir, 'said')
  const agy = h.script(
    join(h.dir, 'agy'),
    `printf '%s\\n' "$NODE_OPTIONS" "\${!#}" > '${said}'; echo '{"result":"ok"}'`,
  )
  const run = (nodeOptions: string) =>
    runAgyWorker({
      ...{ mode: 'review', model: 'neon', worktree: h.dir, prompt: 'keep ${HOME} and $PATH' },
      env: { ...h.env, KOVO_DISPATCH_AGY_BIN: agy, NODE_OPTIONS: nodeOptions },
      localLease: null,
    })
  const res = await run('--no-warnings')
  assert.equal(res.exitCode, 0, res.reason ?? '')
  assertCapped(h.scopes()[0])
  const [options = '', ...prompt] = readFileSync(said, 'utf8').split('\n')
  assert.match(options, /^--no-warnings --max-old-space-size=\d+$/)
  assert.ok(heapMb(options) * 1024 ** 2 < 8 * GIB, options)
  assert.match(prompt.join('\n'), /keep \$\{HOME\} and \$PATH/)
  await run('--max-old-space-size=300 --no-warnings')
  assert.match(readFileSync(said, 'utf8'), /^--max-old-space-size=300 --no-warnings\n/)
})

test('an agy session the cap killed ends with exit 137 and says why', LINUX, async t => {
  const h = host(t, 'usable', 'oom-kill')
  const agy = h.script(join(h.dir, 'agy'), 'kill -KILL $$')
  const res = await runAgyWorker({
    ...{ mode: 'review', model: 'neon', worktree: h.dir, prompt: 'p', localLease: null },
    env: { ...h.env, KOVO_DISPATCH_AGY_BIN: agy },
  })
  assert.deepEqual([res.exitCode, res.reason], [137, 'agy-oom:MemoryMax=8G:result:oom-kill'])
})

test(
  'a command over the cap dies alone: the session goes on, and the kill is still named',
  LINUX,
  async t => {
    const h = host(t, 'usable')
    const root = join(h.dir, 'cgroup')
    const events = join(root, 'agy.scope/memory.events')
    mkdirSync(join(root, 'agy.scope'), { recursive: true })
    // systemd names no OOM result for a scope that outlived the kill; only the cgroup counts it.
    h.script(
      join(h.dir, 'bin/systemctl'),
      'echo MemoryMax=infinity; echo Result=success; echo ControlGroup=/agy.scope',
    )
    const run = async (kills: number) => {
      writeFileSync(events, 'oom 0\noom_kill 0\noom_group_kill 0\n')
      // The kill comes after the tracker's first sample (1 s) and long before its next one.
      const killed = `sleep 1.5; printf 'oom 1\\noom_kill ${kills}\\noom_group_kill 0\\n' > '${events}'; sleep 0.3`
      const agy = h.script(join(h.dir, 'agy'), `${killed}; echo '{"result":"the verdict"}'`)
      return runAgyWorker({
        ...{ mode: 'review', model: 'neon', worktree: h.dir, prompt: 'p', localLease: null },
        env: { ...h.env, KOVO_DISPATCH_AGY_BIN: agy, KOVO_CGROUP_ROOT: root },
      })
    }
    const lost = await run(1)
    assert.match(h.scopes()[0] ?? '', /-p OOMPolicy=continue /)
    assert.deepEqual(
      [lost.exitCode, lost.text, lost.reason],
      [0, 'the verdict', 'agy-oom:MemoryMax=8G:events:oom_kill'],
    )
    const clean = await run(0)
    assert.deepEqual([clean.exitCode, clean.reason], [0, null])
  },
)

test('without a usable scope the session still runs, with the heap cap', LINUX, async t => {
  for (const manager of ['absent', 'refuses-scopes'] as const) {
    const h = host(t, manager)
    const said = join(h.dir, 'said')
    const agy = h.script(
      join(h.dir, 'agy'),
      `echo "$NODE_OPTIONS" > '${said}'; echo '{"result":"ok"}'`,
    )
    const res = await runAgyWorker({
      ...{ mode: 'review', model: 'neon', worktree: h.dir, prompt: 'p', localLease: null },
      env: { ...h.env, KOVO_DISPATCH_AGY_BIN: agy },
    })
    assert.equal(res.exitCode, 0, `${manager}: ${res.reason}`)
    assert.ok(heapMb(readFileSync(said, 'utf8')) > 0, manager)
    assert.deepEqual(h.scopes(), [], manager)
  }
})

test('a repro runs in a capped scope and sees only the environment it was given', LINUX, t => {
  const h = host(t, 'usable')
  const env = { ...h.env, HOST_SECRET: 's', XDG_RUNTIME_DIR: '/run/user/4242' }
  const { result } = runInHost(env, h.dir, 'console.log(JSON.stringify(process.env))', {})
  assert.equal(result.code, 0, result.output)
  assertCapped(h.scopes()[0])
  const seen = JSON.parse(result.output)
  assert.ok(heapMb(seen.NODE_OPTIONS) > 0)
  assert.equal(seen.DBUS_SESSION_BUS_ADDRESS, 'disabled:')
  for (const key of ['HOST_SECRET', 'XDG_RUNTIME_DIR', 'KOVO_WORKER_MEM_MAX'])
    assert.equal(key in seen, false, key)
})

test('a repro over its cap ends the run at once and says why', LINUX, t => {
  const h = host(t, 'usable', 'oom-kill')
  const killed = runInHost(h.env, h.dir, "process.kill(process.pid, 'SIGKILL')", {}).result
  assert.deepEqual([killed.code, killed.timedOut], [137, false])
  assert.match(killed.output, /\[kernel-review\] oom:MemoryMax=8G:result:oom-kill$/)
  // The heap cap alone, on a host without scopes: a real runaway allocation.
  const bare = host(t, 'absent')
  const grow = 'const a = []; for (;;) a.push(new Array(1e5).fill({}))'
  const small = { NODE_OPTIONS: '--max-old-space-size=64' }
  const { result, stderr } = runInHost(bare.env, bare.dir, grow, small)
  assert.deepEqual([result.code, result.timedOut], [134, false])
  assert.match(result.output, /heap out of memory/)
  assert.match(stderr, /no systemd user scope .*repro runs with the Node heap cap only/)
})

test('the repro gate and its scripts are capped; a gate the cap killed is a fault', LINUX, t => {
  const gate = (h: ReturnType<typeof host>, env: NodeJS.ProcessEnv = h.env) => {
    const worktree = join(h.dir, 'wt')
    mkdirSync(join(worktree, 'node_modules'), { recursive: true })
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', worktree, ...args], { env: h.env, encoding: 'utf8' }).trim()
    git('init', '-q')
    git('commit', '-q', '--allow-empty', '-m', 'base')
    const reproScript = 'console.log(JSON.stringify({ confirmed: true }))'
    const claim = { file: 'new.ts', line: 1, summary: 's', classification: 'new_oracle_fp' }
    const findings = [{ ...claim, reproScript }]
    const base = git('rev-parse', 'HEAD')
    const req = { approved: true, findings, worktree, base, logDir: join(h.dir, 'logs') }
    return gateSessionFindings(req, { env, spawnSync })
  }
  const h = host(t, 'usable')
  const found = gate(h)
  assert.equal(found.kind === 'gated' && found.blocking.length, 1, JSON.stringify(found))
  const [gateScope, reproScope] = h.scopes()
  assert.match(gateScope ?? '', /kernel-review-repro-gate-cli\.mts/)
  assert.match(reproScope ?? '', /--permission/)
  assertCapped(gateScope)
  assertCapped(reproScope)

  const oom = host(t, 'usable', 'oom-kill')
  const preload = join(oom.dir, 'die.cjs')
  writeFileSync(preload, "process.kill(process.pid, 'SIGKILL')")
  const killed = gate(oom, { ...oom.env, NODE_OPTIONS: `--require=${preload}` })
  assert.equal(killed.kind, 'fault', JSON.stringify(killed))
  assert.match(killed.kind === 'fault' ? killed.detail : '', /exit=SIGKILL.*oom:MemoryMax=8G/)

  const invalid = gate(host(t, 'usable'), { ...h.env, KOVO_WORKER_MEM_MAX: 'lots' })
  assert.match(invalid.kind === 'fault' ? invalid.detail : '', /invalid KOVO_WORKER_MEM_MAX/)
})

const OLD_LAUNCHER = 'scripts/lib/dispatch-agy.mts'
const SAYS_ENV = `console.log(JSON.stringify({
  argv: process.argv.slice(2),
  options: process.env.NODE_OPTIONS,
  bus: process.env.DBUS_SESSION_BUS_ADDRESS,
}))
console.error('launcher stderr')
process.exitCode = 7`

/** A reviewed checkout from before the cap: an agy launcher that caps nothing, and no `child-mem-cap.mts`. */
function oldCheckout(h: ReturnType<typeof host>, launcher = SAYS_ENV): string {
  const wt = join(h.dir, 'old-wt')
  mkdirSync(join(wt, 'scripts/lib'), { recursive: true })
  writeFileSync(join(wt, OLD_LAUNCHER), launcher)
  assert.equal(existsSync(join(wt, 'scripts/lib/child-mem-cap.mts')), false)
  return wt
}

/** A remote session whose node is this host: the real command, run by bash in the reviewed checkout. */
function remoteSession(wt: string, env: NodeJS.ProcessEnv, prompt = 'p') {
  let command = ''
  const sha = 'a'.repeat(40)
  const ran = runRemoteSession(
    { stream: 's', branch: 'agents/s', localWorktree: wt },
    {
      prompt,
      argv: at => [OLD_LAUNCHER, 'keep ${HOME}', at.worktree, at.promptFile],
    },
    { host: 'h', node: 'n1' },
    {
      repoRoot: wt,
      jobKind: 'post-job-session',
      say: () => {},
      git: () => ({ kind: 'exited', code: 0, stdout: sha, stderr: '' }),
      scheduler: args => {
        // The caller deletes the file after the run. The real argv goes to a process, as in the dispatcher.
        const cmdFile = args[args.indexOf('--cmd-file') + 1]!
        command = readFileSync(cmdFile, 'utf8')
        const run = ['-c', 'exec bash "$0"', cmdFile, ...args]
        const r = spawnSync('bash', run, { cwd: wt, env, encoding: 'utf8' })
        return { status: r.status, stdout: '{}', stderr: r.stderr }
      },
    },
  )
  assert.ok('result' in ran)
  const { status, stdout, stderr } = ran.result
  return { command, status, stdout: String(stdout), stderr: String(stderr) }
}

test('a remote session is capped by its own command when the checkout has no cap', LINUX, t => {
  const h = host(t, 'usable')
  const wt = oldCheckout(h)
  const r = remoteSession(wt, { ...h.env, NODE_OPTIONS: '--no-warnings' })
  assert.match(r.command, /systemd-run --user --scope .*MemoryMax=.*MemorySwapMax=0/)
  assert.equal(r.status, 7, r.stderr)
  assert.match(r.stderr, /launcher stderr/)
  assertCapped(h.scopes()[0])
  assert.match(h.scopes()[0]!, /dispatch-agy\.mts/)
  const said = JSON.parse(r.stdout)
  assert.deepEqual(said.argv.slice(0, 2), ['keep ${HOME}', wt])
  assert.equal(said.bus, 'disabled:')
  assert.match(said.options, /^--no-warnings --max-old-space-size=\d+$/)
  // The node sizes its heap as the capped children of this checkout do.
  const inHost = runInHost(h.env, h.dir, 'console.log(process.env.NODE_OPTIONS)', {}).result
  assert.equal(heapMb(said.options), heapMb(inHost.output))
  for (const [given, want] of [
    ['--max-old-space-size=300 --no-warnings', '--max-old-space-size=300 --no-warnings'],
    [
      '--max-old-space-size=99999 --no-warnings',
      `--max-old-space-size=${heapMb(said.options)} --no-warnings`,
    ],
  ])
    assert.equal(
      JSON.parse(remoteSession(wt, { ...h.env, NODE_OPTIONS: given }).stdout).options,
      want,
    )
})

test('a remote session starts with a prompt too long for one argument', LINUX, t => {
  const h = host(t, 'usable')
  const says = `import { readFileSync } from 'node:fs'
console.log(readFileSync(process.argv.at(-1), 'utf8').length)`
  const r = remoteSession(oldCheckout(h, says), h.env, 'x'.repeat(200_000))
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), '200000')
})

test('a remote session without an override gets the default cap of its node', LINUX, t => {
  const h = host(t, 'usable')
  const { KOVO_WORKER_MEM_MAX: _max, ...env } = h.env
  assert.equal(remoteSession(oldCheckout(h), env).status, 7)
  const { memMaxBytes } = resolveDispatchMemCapConfig({}, env, { totalMemBytes: totalmem() })
  assert.ok(h.scopes()[0]?.includes(`MemoryMax=${memMaxBytes} `), h.scopes()[0])
  const invalid = remoteSession(oldCheckout(h), { ...env, KOVO_WORKER_MEM_MAX: 'lots' })
  assert.equal(invalid.status, 2)
  assert.match(invalid.stderr, /invalid KOVO_WORKER_MEM_MAX 'LOTS'/)
})

test('a remote session on a node without scopes keeps the heap cap and warns', LINUX, t => {
  const h = host(t, 'refuses-scopes')
  const r = remoteSession(oldCheckout(h), h.env)
  assert.equal(r.status, 7, r.stderr)
  assert.ok(heapMb(JSON.parse(r.stdout).options) > 0)
  assert.match(r.stderr, /no systemd user scope \(.*scope refused.*\); post-job runs with the Node/)
  assert.deepEqual(h.scopes(), [])
})

/** The same session on this host, through the review chain. */
function localSession(h: ReturnType<typeof host>, wt: string, env: NodeJS.ProcessEnv = h.env) {
  const reviewer = { kind: 'neon', model: 'm', reason: 't', sumPct: null, node: 'local' } as const
  const pool = JSON.stringify({ nodes: ['local', 'n1'] })
  const at = { ...env, KOVO_POOL_OFF: '1', KOVO_COMPUTE_POOL: pool }
  const up = { online: true, agyVersion: '1', signedIn: true, geminiRemainingPct: 50 }
  const record = { ...up, node: 'local', updatedAt: '2026-01-01T00:00:00Z' }
  const records = join(h.env.KOVO_STATE_DIR!, 'agy-nodes.json')
  writeFileSync(records, JSON.stringify({ nodes: [record] }))
  const got = runReviewerSession(
    { stream: 's', branch: 'agents/s', localWorktree: wt },
    'p',
    'kovo-x-',
    {
      repoRoot: wt,
      env: at,
      say: () => {},
      spawnSync,
      opts: { cwd: wt, env: at, encoding: 'utf8', maxBuffer: 64 << 20 },
    },
    { reviewer },
  )
  assert.ok(got.kind === 'ran', JSON.stringify(got))
  return got.result
}

test('a session on this host is capped when the launcher it starts caps nothing', LINUX, t => {
  const h = host(t, 'usable')
  const wt = oldCheckout(h)
  const r = localSession(h, wt)
  assert.equal(r.status, 7, String(r.stderr))
  assertCapped(h.scopes()[0])
  assert.match(h.scopes()[0]!, /dispatch-agy\.mts/)
  assert.ok(heapMb(JSON.parse(String(r.stdout)).options) > 0)
  const invalid = localSession(h, wt, { ...h.env, KOVO_WORKER_MEM_MAX: 'lots' })
  assert.equal(invalid.status, 1)
  assert.match(String(invalid.stderr), /invalid KOVO_WORKER_MEM_MAX/)
})

test('a session its cap killed exits 137 and says why, remote or local', LINUX, t => {
  const h = host(t, 'usable', 'oom-kill')
  const wt = oldCheckout(h, "process.kill(process.pid, 'SIGKILL')")
  for (const r of [remoteSession(wt, h.env), localSession(h, wt)]) {
    assert.equal(r.status, 137)
    assert.match(String(r.stderr), /\[child-mem-cap\] post-job oom:MemoryMax=8G:result:oom-kill/)
  }
})

test('a session that lost only a child to its cap keeps its exit 0 and its answer', LINUX, t => {
  const h = host(t, 'usable', 'oom-kill')
  const wt = oldCheckout(h, "console.log('KERNEL_REVIEW_REJECT')")
  for (const r of [remoteSession(wt, h.env), localSession(h, wt)]) {
    assert.equal(r.status, 0, String(r.stderr))
    assert.equal(r.stdout, 'KERNEL_REVIEW_REJECT\n')
    assert.match(String(r.stderr), /\[child-mem-cap\] post-job oom:MemoryMax=8G:result:oom-kill/)
  }
})
