/**
 * A lab that rests starts only through Kovo, on a real engine, for a lab with one service per restart policy that notes each of its
 * starts in the lab's volume. After `kovo lab stop`, after `kovo down`, after a boot that Kovo refuses, and after a stop by something
 * else beside a nested lab:
 *
 * - the containers and the volume stay, and no restart or crash of the engine and no `docker start` starts one of them;
 * - meanwhile the app's path leads to another folder, in which none of that makes, changes or removes anything;
 * - control: after a plain `docker stop`, a restart of the engine starts `always` and `on-failure` again;
 * - the next start through Kovo brings back the same containers, with their policies, limits and data, also what is in an anonymous
 *   volume or in the container itself;
 * - all of that holds too for a lab that `kovo setup` stops because the user moved on to another app;
 * - then a lab in a folder inside this one's may start, which it may not after a plain `docker stop`.
 *
 * The engine that restarts is one of its own, without rights on this computer and without a network: the test starts it in namespaces
 * of its own (Linux with `dockerd`, `unshare` and a systemd user session; elsewhere that test is skipped and says so).
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one pinned image.
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { runCli }: any = await cli('cli.mjs')
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { labProjectName }: any = await cli('lab-engine.mjs')
const { rememberLabFolder }: any = await cli('lab-folders.mjs')
const {
  beginStart,
  KOVO_STARTS_IT,
  restLab,
  stopAndKeepLabs,
  stopRefusedLab,
  stopRunningLabs,
}: any = await cli('lab-stop.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')
const { mayRunHere }: any = await cli('nested-labs.mjs')
const { stopLeftLabs }: any = await cli('setup-app.mjs')
const { initialSetupState }: any = await cli('setup-state.mjs')

const skip = process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1'
type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer }
/** `restart`: an orderly one; `crash`: the engine and all it runs are killed, and it starts again. */
type Again = { restart: () => Promise<void>; crash: () => Promise<void> }
type Engine = { env: NodeJS.ProcessEnv; image: string; again: Again | null }

const execFileAsync = promisify(execFile)
/** One command run to its end, whatever its exit code. */
async function run(cmd: string, args: string[], env: NodeJS.ProcessEnv, options: Options = {}) {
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

const POLICIES = {
  always: 'always',
  stopped: 'unless-stopped',
  failing: 'on-failure:5',
  plain: 'no',
}
const SERVICES = Object.keys(POLICIES)
/** Volumes inside the app's folder: a usual name, one that only this app has, and a deeper one. */
const TARGETS = ['node_modules', `app-${randomBytes(4).toString('hex')}`, 'a/b/c']
/** Where a service keeps what its first start wrote: in the container itself, and in its anonymous volumes. */
const KEPT = ['/own', ...TARGETS.map(target => `/app/${target}`)]
/** Without a handler for the stop signal, so that its stop is a failure (137), as with many a real service. */
const APP = `const fs = require('fs')
fs.appendFileSync('/data/' + process.env.NAME, 'started\\n')
for (const dir of ${JSON.stringify(KEPT)})
  if (!fs.existsSync(dir + '/kept')) { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(dir + '/kept', String(Math.random())) }
setInterval(() => {}, 1000)`
const READ_KEPT = `for (const dir of ${JSON.stringify(KEPT)}) console.log(require('fs').readFileSync(dir + '/kept', 'utf8'))`
/** The folder and all in it, with owner, rights and times. */
const listing = (folder: string) =>
  ['.', ...readdirSync(folder, { recursive: true, encoding: 'utf8' })].sort().map(name => {
    const at = lstatSync(join(folder, name), { bigint: true })
    return [name, at.ino, at.uid, at.gid, at.mode, at.size, at.mtimeNs, at.ctimeNs].join(' ')
  })
const LOCKED = { cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], network_mode: 'none' }

async function stopAndStart(t: TestContext, { env, image, again }: Engine) {
  const docker = (args: string[], options?: Options) => run('docker', args, env, options)
  const ask = async (...args: string[]) => {
    const res = await docker(args)
    assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
    return res.stdout.trim()
  }
  const top = mkdtempSync(join(tmpdir(), 'kovo-lab-stop-'))
  const [repo, home, user] = ['app', 'kovo-home', 'user'].map(name => join(top, name))
  for (const dir of [join(repo, '.kovo'), home, user]) mkdirSync(dir, { recursive: true })
  // The services have no rights beyond those of anybody else.
  chmodSync(repo, 0o755)
  const project = labProjectName(repo)
  const file = join(repo, '.kovo', 'lab.compose.yml')
  // The engine that restarts is not allowed to limit memory.
  const limited = again === null ? { mem_limit: '256m', memswap_limit: '300m' } : {}
  const services = Object.fromEntries(
    Object.entries(POLICIES).map(([name, policy]) => [
      name,
      {
        ...{ image, restart: policy, stop_grace_period: '0s', ...LOCKED },
        // The second folder is not there: Docker makes it at a start.
        volumes: ['..:/app', '../made:/made', 'data:/data', ...TARGETS.map(one => `/app/${one}`)],
        ...(name === 'stopped' ? limited : {}),
        ...{ entrypoint: ['node', '-e', APP], environment: { NAME: name } },
      },
    ]),
  )
  writeFileSync(file, JSON.stringify({ services, volumes: { data: {} } }))
  const compose = (args: string[], options?: Options) =>
    docker(['compose', '-p', project, '-f', file, ...args], options)
  const neighbour = `${project}-neighbour`
  t.after(async () => {
    await docker(['rm', '-f', neighbour])
    // A failure can leave the path where it leads elsewhere, and Compose needs the lab file.
    if (existsSync(`${repo}-before`)) comesBack()
    const down = await compose(['down', '--volumes', '--timeout', '0'])
    // What Docker made in the app's folder may belong to another user.
    const inTop = ['--network', 'none', '-v', `${top}:/top`, '--entrypoint', 'sh', image]
    await docker(['run', '--rm', ...inTop, '-c', 'rm -rf /top/*'])
    rmSync(top, { recursive: true, force: true })
    assert.equal(down.code, 0, down.stderr)
  })
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)

  const runner = (cmd: string, args: string[], options?: Options) => run(cmd, args, env, options)
  const clock = { now: Date.now, sleep: (ms: number) => delay(ms) }
  const sandbox = { ...clock, homedir: user, env: {}, runner, err: () => {} }
  const engine = { kovoProject: `${project}-none`, docker, compose, sandbox }
  /** What a boot and a restore do with the containers. */
  const start = async () => {
    assert.deepEqual(await beginStart(engine, home, project, repo), { kind: 'begun' })
    const drops = Object.fromEntries(SERVICES.map(name => [name, { cap_drop: ['ALL'] }]))
    const up = await bringLabUp(clock, {
      ...{ attempt: 'boot', engine, lab: compose, recreate: false, seeded: new Set() },
      place: { root: repo, hostRoot: repo },
      boot: { project, before: await containerStops(engine, project) },
      override: JSON.stringify({ services: drops }),
      deadline: Date.now() + 120_000,
      model: JSON.parse(config.stdout),
    })
    assert.equal(up.kind, 'up', JSON.stringify(up))
  }
  const labStop = async (kind = 'stopped') => {
    let out = ''
    await runCli(['lab', 'stop', '--app-folder', repo, '--json'], {
      ...{ ...clock, env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' }, homedir: user },
      ...{ cwd: top, platform: 'linux', runner, setup: { labEngine: () => engine } },
      ...{ stdout: (text: string) => (out += text), stderr: () => {} },
    })
    const { status, data } = JSON.parse(out)
    assert.deepEqual([status, data.lab], ['ok', { kind }], out)
  }
  const setupMovesOn = async () => {
    const state = { ...initialSetupState(0), leftLabs: [repo] }
    const deps = { restLab, labEngine: () => engine }
    const said: string[] = []
    const next = await stopLeftLabs(clock, home, state, deps, (text: string) => said.push(text))
    assert.equal(next.leftLabs, undefined, said.join())
  }
  const down = async () => {
    const stopped = { name: repo, stop: { kind: 'stopped' }, returns: false }
    const done = await stopRunningLabs(clock, engine, home, false)
    assert.deepEqual(done, { kind: 'done', labs: [stopped] })
  }
  /** Whether a lab may start in a folder inside this one's. */
  const innerMayStart = async () => {
    const at = { ...clock, platform: 'linux' }
    return (await mayRunHere(at, engine, home, join(repo, 'api'))).kind === 'free'
  }
  const idOf = (name: string) =>
    ask('ps', '-aq', '--no-trunc', '--filter', `name=^${project}-${name}-1$`)
  const each = async (format: string) => {
    const found = await Promise.all(
      SERVICES.map(async name => [name, await ask('inspect', '-f', format, await idOf(name))]),
    )
    return Object.fromEntries(found)
  }
  const running = async () => {
    const states = await each('{{.State.Running}}')
    return SERVICES.filter(name => states[name] === 'true')
  }
  const POLICY =
    '{{.HostConfig.RestartPolicy.Name}}:{{.HostConfig.RestartPolicy.MaximumRetryCount}}'
  /** How often each service started, by the notes in the volume. */
  const starts = async () => {
    const lines = "require('fs').readFileSync('/data/' + n, 'utf8').split('\\n').length - 1"
    const count = `for (const n of ${JSON.stringify(SERVICES)}) console.log(${lines})`
    const flags = [
      '--rm',
      '--network',
      'none',
      '--cap-drop',
      'ALL',
      '-v',
      `${project}_data:/data:ro`,
    ]
    return (await ask('run', ...flags, '--entrypoint', 'node', image, '-e', count)).split('\n')
  }

  const LIMITS = '{{.HostConfig.Memory}}:{{.HostConfig.MemorySwap}}'
  const kept = () =>
    Promise.all(SERVICES.map(async name => ask('exec', await idOf(name), 'node', '-e', READ_KEPT)))
  /** Another folder is where the app's path leads, until `comesBack`. */
  const elsewhere = join(top, 'elsewhere')
  mkdirSync(join(elsewhere, 'a'), { recursive: true })
  writeFileSync(join(elsewhere, 'a', 'file'), 'of somebody else')
  const leadsElsewhere = () => {
    renameSync(repo, `${repo}-before`)
    symlinkSync(elsewhere, repo)
  }
  const comesBack = () => {
    rmSync(repo)
    renameSync(`${repo}-before`, repo)
  }

  await start()
  assert.deepEqual(await running(), SERVICES)
  const [ids, policies] = [await each('{{.Id}}'), await each(POLICY)]
  const [limits, data] = [await each(LIMITS), await kept()]
  if (again === null) assert.equal(limits['stopped'], '268435456:314572800')
  const idle = ['--entrypoint', 'node', image, '-e', 'setInterval(() => {}, 1000)']
  const alone = [
    '--network',
    'none',
    '--cap-drop',
    'ALL',
    '--restart',
    'always',
    '--stop-timeout',
    '1',
  ]
  await ask('run', '-d', ...strangerOwned, '--name', neighbour, ...alone, ...idle)
  const startedAt = () => ask('inspect', '-f', '{{.State.Running}} {{.State.StartedAt}}', neighbour)
  /** The engine starts what it starts by itself: it is through once the neighbour runs again, and a moment later. */
  const engineRestarts = async (restartEngine: () => Promise<void>) => {
    const before = await startedAt()
    await restartEngine()
    for (let now = before; now === before || !now.startsWith('true'); now = await startedAt())
      await delay(200)
    await delay(3_000)
  }

  if (again !== null) {
    await ask('stop', '-t', '0', ...Object.values<string>(ids))
    await engineRestarts(again.restart)
    const back = await running()
    t.diagnostic(`control: after a plain stop, the engine started ${back.join(' and ')} again`)
    assert.deepEqual(back, ['always', 'failing'])
    await ask('stop', '-t', '0', ...Object.values<string>(ids))
    await start()
  }
  rememberLabFolder(home, project, repo)
  assert.equal(await innerMayStart(), false)
  await ask('stop', '-t', '0', ...Object.values<string>(ids))
  assert.equal(await innerMayStart(), false, 'control: a plain stop keeps the policies')
  await start()
  const setPolicies = async (policyOf: (name: string) => string) => {
    for (const name of SERVICES) await ask('update', '--restart', policyOf(name), ids[name])
  }
  const own = (name: string) => POLICIES[name as keyof typeof POLICIES]
  const noPolicies = Object.fromEntries(SERVICES.map(name => [name, 'no:0']))
  /** Each leaves the lab at rest. */
  const stops: Record<string, () => Promise<void>> = {
    'kovo lab stop': () => labStop(),
    'a switch of setup to another app': setupMovesOn,
    'a boot that Kovo refuses': async () => {
      const said = await stopRefusedLab(clock, engine, home, project)
      assert.equal(said, ' Kovo stopped the lab, which was still running; its data stays.')
    },
    'kovo down': down,
    'kovo down, twice': async () => {
      await down()
      assert.deepEqual(await stopRunningLabs(clock, engine, home, false), {
        kind: 'done',
        labs: [],
      })
    },
    'kovo down and kovo lab stop': async () => {
      await down()
      await labStop('not_running')
    },
    'kovo down and an uninstall that keeps the lab': async () => {
      await down()
      const kept = { kind: 'done', labs: [{ project, repo, stop: { kind: 'not_running' } }] }
      const isOurs = (one: string) => one === project
      assert.deepEqual(await stopAndKeepLabs(clock, engine, home, isOurs), kept)
    },
    'a stop by an older Kovo, and the start of a lab in the folder around': async () => {
      await ask('stop', '-t', '0', ...Object.values<string>(ids))
      await setPolicies(() => 'unless-stopped')
      const outer = { ...clock, platform: 'linux' }
      assert.deepEqual(await mayRunHere(outer, engine, home, top), { kind: 'free' })
    },
  }
  for (const [how, stop] of Object.entries(stops)) {
    const atRest = await starts()
    await stop()
    assert.deepEqual([await running(), await each(POLICY)], [[], noPolicies], how)
    // Both locks: a swap limit that Docker refuses, and a network that it does not have.
    const swaps = Object.values(await each('{{.HostConfig.MemorySwap}}'))
    const nets = Object.values<string>(await each('{{json .NetworkSettings.Networks}}'))
    const locks = nets.map(text => JSON.parse(text)[KOVO_STARTS_IT]?.NetworkID)
    assert.deepEqual([swaps, locks], [SERVICES.map(() => '1'), SERVICES.map(() => '')], how)
    assert.deepEqual([await each('{{.Id}}'), await starts()], [ids, atRest], `kept after ${how}`)
    leadsElsewhere()
    const before = listing(elsewhere)
    const byHand = async () => {
      for (const name of SERVICES) {
        const res = await docker(['start', ids[name]])
        assert.notEqual(res.code, 0, `${name} after ${how}`)
        assert.match(res.stderr, /Memoryswap limit/i)
      }
      const whole = await docker(['compose', '-p', project, 'start'])
      assert.notEqual(whole.code, 0, `compose start after ${how}`)
    }
    if (again !== null)
      for (const ends of [again.restart, again.crash]) {
        await engineRestarts(ends)
        assert.deepEqual(listing(elsewhere), before, `the engine started again after ${how}`)
      }
    await ask('restart', '-t', '0', neighbour)
    await delay(1_000)
    assert.deepEqual(await running(), [], how)
    await byHand()
    // Docker has written down that they did not start.
    if (again !== null) await engineRestarts(again.crash)
    assert.deepEqual([await running(), await starts()], [[], atRest], how)
    assert.deepEqual(listing(elsewhere), before, `starts by hand after ${how}`)
    comesBack()
    // Asked last: a lab that may start makes the ones beside it start only through Kovo.
    assert.equal(await innerMayStart(), true, how)
    await start()
    assert.deepEqual(await running(), SERVICES)
    if (how.startsWith('a stop')) {
      assert.deepEqual([...new Set(Object.values(await each(POLICY)))], ['unless-stopped:0'])
      await setPolicies(own)
    }
    assert.deepEqual([await each('{{.Id}}'), await each(POLICY)], [ids, policies])
    // -1 is no limit too.
    const now = Object.values<string>(await each(LIMITS)).map(one => one.replace(/^0:-1$/, '0:0'))
    assert.deepEqual(now, Object.values(limits))
    assert.deepEqual(await kept(), data)
    assert.deepEqual(
      await starts(),
      atRest.map(count => String(Number(count) + 1)),
    )
    t.diagnostic(`after ${how}: nothing but the next start through Kovo started it`)
  }
}

test(
  'a resting lab starts only through Kovo, with the same containers and data',
  { skip },
  async t => {
    const pulled = await run('docker', ['pull', '--quiet', GATE_IMAGE], process.env)
    assert.equal(pulled.code, 0, pulled.stderr)
    await stopAndStart(t, { env: process.env, image: GATE_IMAGE, again: null })
  },
)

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

test(
  'a resting lab starts only through Kovo, also when the engine restarts or crashes',
  { skip },
  async t => {
    const can = spawnSync('systemd-run', [...SCOPE, 'dockerd', '--version'], { encoding: 'utf8' })
    if (can.status !== 0)
      return t.skip(`no engine of its own here: ${String(can.error ?? can.stderr).trim()}`)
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
    await t.test('stop, restart, start', nested => stopAndStart(nested, { env, image, again }))
  },
)
