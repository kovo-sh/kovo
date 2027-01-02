/**
 * A Docker engine that a test may restart: one of its own, without rights on this computer and without a network, in namespaces of its own
 * (Linux with `dockerd`, `unshare` and a systemd user session).
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { withSessionBus } from '../../scripts/lib/session-bus-env.mts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'

const SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const { GATE_IMAGE }: any = await import(pathToFileURL(join(SRC, 'lab-egress.mjs')).href)

export type Res = { code: number; stdout: string; stderr: string }
export type Options = { input?: Buffer }
/** `restart`: an orderly one; `crash`: the engine and all it runs are killed, and it starts again. */
export type Again = { restart: () => Promise<void>; crash: () => Promise<void> }
export type Engine = { env: NodeJS.ProcessEnv; image: string; again: Again | null }

const execFileAsync = promisify(execFile)
/** One command run to its end, whatever its exit code. */
export async function run(
  cmd: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  options: Options = {},
) {
  const running = execFileAsync(cmd, args, { env, maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }): Res => ({ code: 0, stdout, stderr }),
    (error): Res => ({
      code: Number(error.code) || 1,
      stdout: error.stdout,
      stderr: error.stderr || String(error.message),
    }),
  )
}

/** `$1`: a folder for the engine's data and socket. It is root only in its own user namespace. */
const OWN_ENGINE = `
mount -t tmpfs none /run && mount -t cgroup2 none /sys/fs/cgroup && mkdir /sys/fs/cgroup/init || exit 1
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p >/sys/fs/cgroup/init/cgroup.procs; done 2>/dev/null
export XDG_RUNTIME_DIR=/run
exec dockerd --data-root "$1/data" --exec-root /run/d --pidfile /run/d.pid -H "unix://$1/s.sock" --bridge=none \\
  --iptables=false --ip6tables=false --config-file "$1/none.json"`
const ROOT_INSIDE = ['--user', '--map-auto', '--map-root-user']
const SPACES = [
  ...ROOT_INSIDE,
  '--mount',
  '--net',
  '--pid',
  '--cgroup',
  '--fork',
  '--kill-child',
  '--mount-proc',
]
const SCOPE = ['--user', '--scope', '--quiet', '-p', 'Delegate=yes', 'unshare', ...SPACES]

/**
 * Start it, with the image of Kovo's lab helpers in it; the end of the test removes it. `missing`: why this computer cannot have one.
 */
export async function ownEngine(
  t: TestContext,
): Promise<(Engine & { again: Again }) | { missing: string }> {
  const can = spawnSync('systemd-run', [...SCOPE, 'dockerd', '--version'], {
    encoding: 'utf8',
    env: withSessionBus(process.env),
  })
  if (can.status !== 0) return { missing: String(can.error ?? can.stderr).trim() }
  // On a disk: the engine cannot lay its images over a RAM file system in a user namespace everywhere.
  const cache = join(homedir(), '.cache')
  mkdirSync(cache, { recursive: true })
  const dir = mkdtempSync(join(cache, 'kovo-own-engine-'))
  writeFileSync(join(dir, 'none.json'), '{}')
  const env: NodeJS.ProcessEnv = { ...process.env, DOCKER_HOST: `unix://${join(dir, 's.sock')}` }
  delete env['DOCKER_CONTEXT']
  const log = join(dir, 'log')
  const begin = async () => {
    const host = { defer: (end: () => unknown) => t.after(async () => void (await end())) }
    const command = [...SCOPE, 'sh', '-c', OWN_ENGINE, 'sh', dir]
    const { child: started } = spawnDisposable(host, 'systemd-run', command, {
      env: withSessionBus(process.env),
      stdio: ['ignore', openSync(log, 'a'), openSync(log, 'a')],
    })
    const ended = new Promise<void>(done => started.on('exit', () => done()))
    while ((await run('docker', ['version'], env)).code !== 0) {
      assert.equal(started.exitCode, null, readFileSync(log, 'utf8').slice(-2_000))
      await delay(200)
    }
    return { pid: started.pid, ended }
  }
  let own: Awaited<ReturnType<typeof begin>> | null = null
  /** The process of `dockerd`: the one child of `unshare`. */
  const engineOf = (pid: number | undefined) =>
    Number(readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').trim())
  /** An orderly stop, as the service manager does it: the signal is for `dockerd`. */
  const end = async () => {
    if (own === null) return
    process.kill(engineOf(own.pid), 'SIGTERM')
    await own.ended
    own = null
  }
  t.after(async () => {
    await end()
    // What the engine wrote belongs to users of its namespace.
    const gone = await run('unshare', [...ROOT_INSIDE, 'rm', '-rf', dir], process.env)
    assert.equal(gone.code, 0, gone.stderr)
  })
  own = await begin()
  const pulled = await run('docker', ['pull', '--quiet', GATE_IMAGE], process.env)
  assert.equal(pulled.code, 0, pulled.stderr)
  const saved = join(dir, 'image.tar')
  for (const [args, on] of [
    [['save', '-o', saved, GATE_IMAGE], process.env],
    [['load', '-i', saved], env],
  ] as const) {
    const done = await run('docker', [...args], on)
    assert.equal(done.code, 0, done.stderr)
  }
  const image = (await run('docker', ['images', '-aq', '--no-trunc'], env)).stdout.trim()
  const again: Again = {
    restart: async () => {
      await end()
      own = await begin()
    },
    crash: async () => {
      if (own === null) return
      const dockerd = engineOf(own.pid)
      // With `unshare` goes the first process of its namespace, and with that all the others.
      process.kill(own.pid as number, 'SIGKILL')
      await own.ended
      // It ends last, and has its files open until then.
      while (existsSync(`/proc/${dockerd}`)) await delay(50)
      own = await begin()
    },
  }
  return { env, image, again }
}
