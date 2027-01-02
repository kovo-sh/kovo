/**
 * `BwrapWorkerBackend`: the production `LinuxWorkerBackend` over rootless `bwrap` instead of a container engine, for
 * fast local loops. Only the engine differs. {@link createBwrapEngine} serves the backend's two engine seams
 * (`dockerRunner`, `sessionSpawner`), so the staged `/repos` snapshot, the mounts, the memory / CPU / process limits, the
 * session channel and the confirmed teardown are the Docker worker's own code, read from the very `container create`
 * arguments Docker would get. An argument this engine does not know is refused, never dropped.
 *
 * A sandbox sees an empty read-only root with the host's `/usr`, the running `node`, the worker bridge and the
 * production mounts. No `$HOME`, `/etc`, `/var`, checkout or data directory, no network, no capabilities, and no host
 * environment: `bwrap` itself starts with a bare one, because its own stays readable inside as `/proc/1/environ`.
 *
 * Limits are cgroup v2. One `systemd-run --user --scope` per process is delegated to us (the shared pool), and every
 * sandbox is a child cgroup of it: a scope of its own per sandbox costs several times the sandbox itself. systemd moves
 * each sandbox into its cgroup, because the kernel lets a caller outside the user manager (an ssh session) move nothing
 * there itself. The pool ends with this process. A host without user namespaces, a user manager or the shell tools is refused with the typed startup
 * error, so a caller can choose the Docker backend; nothing ever runs without its limits.
 *
 * Differences from the worker image: `/tmp` is not `noexec` (bwrap cannot), and the tools are the host's `/usr` ones, so
 * the image's offline scanners are absent.
 */
import { type ChildProcess, execFile, spawn } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readlinkSync,
  realpathSync,
  rmdirSync,
  writeFileSync,
} from 'node:fs'
import { Socket } from 'node:net'
import { userInfo } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { createInterface } from 'node:readline'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { LinuxWorkerBackend } from '../../src/server/runtime/sandbox/worker-backend.ts'
import type { DockerRunner } from '../../src/server/runtime/sandbox/worker-backend-types.ts'
import { WorkerSandboxStartupError } from '../../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { withSessionBus } from './session-bus-env.mts'
import { WORKERS_SLICE } from './worker-memcap-proportional.mts'

const run = promisify(execFile)

const WORKER_SOURCE_DIR = fileURLToPath(new URL('../../worker/', import.meta.url))
const WORKER_DIR = '/opt/kovo-worker'
const HOST_PATH = '/usr/bin:/bin'
/** The worker image's `ENTRYPOINT`. */
const WORKER_ENTRYPOINT = ['node', '--max-old-space-size=512', `${WORKER_DIR}/bridge.ts`] as const
/** The worker image's `ENV`, as far as its tools exist here. */
const WORKER_ENV = {
  PATH: `${WORKER_DIR}/node_modules/.bin:/usr/local/bin:/usr/bin:/bin`,
  HOME: '/tmp',
  KOVO_SCRATCH: '/tmp/kovo-scratch',
  PYTHONDONTWRITEBYTECODE: '1',
} as const
/** What the prompts promise a worker shell (the image installs them). */
const SHELL_TOOLS = ['bash', 'git', 'jq', 'python3', 'rg'] as const
/** Docker's own `/dev/shm` size. */
const SHM_SIZE = '64m'
const CPU_PERIOD_US = 100_000
/** Host memory guard on a one-shot reply, as the Docker runner has it. */
const ONE_SHOT_REPLY_BYTES = 16 * 1024 * 1024

/**
 * Names its cgroup, then waits for EOF. Shell builtins alone: an exited child still occupies the scope's root for a moment,
 * and the kernel refuses (`EBUSY`) to limit the children of an occupied cgroup.
 */
const POOL_HOLDER = 'read -r line < /proc/self/cgroup && echo "$line" && read -r _ || true'
/**
 * `$0` bus address, `$1` scope, `$2` child cgroup, then the command. Joins before anything else runs, and reads the
 * result back; a failed join starts nothing.
 */
const JOIN_AND_EXEC = `
busctl --address="$0" call org.freedesktop.systemd1 /org/freedesktop/systemd1 \\
  org.freedesktop.systemd1.Manager AttachProcessesToUnit ssau "$1" "/$2" 1 $$ < /dev/null || exit 1
read -r at < /proc/self/cgroup
case "$at" in
  *"/$1/$2") shift 2 && exec "$@" ;;
  *) echo "the sandbox is in $at, not in $1/$2" >&2; exit 1 ;;
esac`

interface SandboxSpec {
  readonly name: string
  readonly uid: string
  readonly gid: string
  readonly memoryBytes: number
  readonly swapBytes: number
  readonly cpus: number
  readonly pids: number
  readonly env: readonly (readonly [string, string])[]
  readonly tmpfs: readonly { readonly target: string; readonly size: string }[]
  readonly binds: readonly {
    readonly source: string
    readonly target: string
    readonly readonly: boolean
  }[]
  /** What follows the image: arguments of the entrypoint. */
  readonly args: readonly string[]
}

function bytesOf(size: string): number {
  const [, digits, unit] = /^(\d+)([kmg]?)$/.exec(size) ?? []
  if (digits === undefined) throw new Error(`bwrap engine: unreadable size ${size}`)
  return Number(digits) * 1024 ** ['', 'k', 'm', 'g'].indexOf(unit ?? '')
}

function positive(flag: string, value: string): number {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) throw new Error(`bwrap engine: ${flag} ${value} is no limit`)
  return n
}

function bindOf(spec: string): SandboxSpec['binds'][number] {
  const fields = new Map(
    spec.split(',').map(part => {
      const at = part.indexOf('=')
      return at < 0 ? ([part, ''] as const) : ([part.slice(0, at), part.slice(at + 1)] as const)
    }),
  )
  const [source, target] = [fields.get('source'), fields.get('target')]
  const known = ['type', 'source', 'target', 'readonly', 'relabel'] // SELinux labels: containers only
  if (
    fields.get('type') !== 'bind' ||
    !source ||
    !target ||
    [...fields.keys()].some(k => !known.includes(k))
  )
    throw new Error(`bwrap engine: only plain bind mounts are supported, not ${spec}`)
  return { source, target, readonly: fields.has('readonly') }
}

/** The worker's `container create` arguments; every limit and isolation flag must be there. */
function parseCreate(args: readonly string[]): SandboxSpec {
  const once = new Map<string, string>()
  const env: [string, string][] = []
  const tmpfs: SandboxSpec['tmpfs'][number][] = []
  const binds: SandboxSpec['binds'][number][] = []
  let at = 0
  for (; args[at]?.startsWith('--'); at += 1) {
    const flag = args[at]!
    if (flag === '--interactive' || flag === '--read-only') {
      once.set(flag, '')
      continue
    }
    at += 1
    const value = args[at]
    if (value === undefined) throw new Error(`bwrap engine: ${flag} has no value`)
    switch (flag) {
      case '--name':
      case '--user':
      case '--network':
      case '--cap-drop':
      case '--security-opt':
      case '--pids-limit':
      case '--cpus':
      case '--memory':
      case '--memory-swap':
        once.set(flag, value)
        break
      case '--env': {
        const eq = value.indexOf('=')
        if (eq < 1) throw new Error(`bwrap engine: --env ${value} has no value`)
        env.push([value.slice(0, eq), value.slice(eq + 1)])
        break
      }
      case '--tmpfs': {
        const [target = '', options = ''] = value.split(':')
        const size = options.split(',').find(o => o.startsWith('size='))
        if (!size) throw new Error(`bwrap engine: --tmpfs ${value} has no size`)
        tmpfs.push({ target, size: size.slice('size='.length) })
        break
      }
      case '--mount':
        binds.push(bindOf(value))
        break
      // About the container engine alone. The sandbox runs as the host user who owns the mounts, so it needs no group.
      case '--pull':
      case '--log-driver':
      case '--label':
      case '--group-add':
      case '--userns':
        break
      default:
        throw new Error(`bwrap engine: unknown create flag ${flag}`)
    }
  }
  const need = (flag: string, want?: string): string => {
    const value = once.get(flag)
    if (value === undefined || (want !== undefined && value !== want))
      throw new Error(`bwrap engine: a worker is created with ${flag} ${want ?? ''}`.trimEnd())
    return value
  }
  need('--read-only')
  need('--network', 'none')
  need('--cap-drop', 'ALL')
  need('--security-opt', 'no-new-privileges')
  const [uid = '', gid = ''] = need('--user').split(':')
  const memoryBytes = positive('--memory', String(bytesOf(need('--memory'))))
  return {
    name: need('--name'),
    ...{ uid, gid, memoryBytes, env, tmpfs, binds },
    swapBytes: Math.max(0, bytesOf(need('--memory-swap')) - memoryBytes),
    cpus: positive('--cpus', need('--cpus')),
    pids: positive('--pids-limit', need('--pids-limit')),
    args: args.slice(at + 1), // after the image
  }
}

/** The host's system runtime, and nothing of the host's own data: `/usr/local` is emptied for the running `node`. */
function systemRuntimeArgs(): string[] {
  const links = ['/bin', '/sbin', '/lib', '/lib64'].flatMap(path => {
    if (!existsSync(path)) return []
    return lstatSync(path).isSymbolicLink()
      ? ['--symlink', readlinkSync(path), path]
      : ['--ro-bind', path, path]
  })
  return [
    ...['--ro-bind', '/usr', '/usr', ...links],
    ...[
      '--tmpfs',
      '/usr/local',
      '--ro-bind',
      realpathSync(process.execPath),
      '/usr/local/bin/node',
    ],
    ...['--ro-bind-try', '/etc/alternatives', '/etc/alternatives'], // Debian's `/usr/bin` links go through it
    ...['--remount-ro', '/usr/local'],
  ]
}

const tmpfsArgs = (target: string, size: string): string[] => [
  ...['--size', String(bytesOf(size)), '--perms', '1777', '--tmpfs', target],
]

function bwrapArgs(spec: SandboxSpec, entrypoint: readonly string[]): string[] {
  const env = Object.entries({ ...WORKER_ENV, ...Object.fromEntries(spec.env) })
  return [
    ...[
      '--unshare-all',
      '--unshare-user',
      '--disable-userns',
      '--uid',
      spec.uid,
      '--gid',
      spec.gid,
    ],
    ...['--die-with-parent', '--new-session', '--clearenv'],
    ...env.flatMap(([key, value]) => ['--setenv', key, value]),
    ...['--tmpfs', '/', ...systemRuntimeArgs(), '--proc', '/proc', '--dev', '/dev'],
    ...tmpfsArgs('/dev/shm', SHM_SIZE),
    ...spec.tmpfs.flatMap(t => tmpfsArgs(t.target, t.size)),
    ...['bridge.ts', 'shell-exec.ts', 'package.json', 'node_modules'].flatMap(file => [
      ...['--ro-bind', realpathSync(join(WORKER_SOURCE_DIR, file)), `${WORKER_DIR}/${file}`],
    ]),
    ...spec.binds.flatMap(b => [b.readonly ? '--ro-bind' : '--bind', b.source, b.target]),
    ...['--remount-ro', '/dev', '--remount-ro', '/', '--chdir', WORKER_DIR, '--'],
    ...entrypoint,
    ...spec.args,
  ]
}

/** Refuses a host that cannot run the sandbox at all. */
async function assertHostRunsSandboxes(): Promise<void> {
  const missing = SHELL_TOOLS.filter(tool => !existsSync(`/usr/bin/${tool}`))
  if (missing.length > 0)
    throw new WorkerSandboxStartupError(
      'CONTAINER_ENGINE_UNAVAILABLE',
      `the bwrap sandbox uses the host's /usr/bin, which has no ${missing.join(', ')}`,
    )
  const probe = [
    '--unshare-all',
    '--unshare-user',
    '--disable-userns',
    '--ro-bind',
    '/',
    '/',
    'true',
  ]
  await run('bwrap', probe, { env: { PATH: HOST_PATH } }).catch((cause: unknown) => {
    const why = cause instanceof Error ? cause.message.trim() : String(cause)
    throw new WorkerSandboxStartupError(
      'CONTAINER_ENGINE_UNAVAILABLE',
      `rootless bwrap does not start on this host (${why})`,
      { cause },
    )
  })
}

/** Empty the scope's root of its `holder` (a cgroup with processes cannot have limited children); returns its directory. */
function delegateLimits(cgroupLine: string, holder: number): string {
  const pool = `/sys/fs/cgroup${cgroupLine.split(':').slice(2).join(':')}`
  mkdirSync(join(pool, 'holder'))
  writeFileSync(join(pool, 'holder', 'cgroup.procs'), `${holder}`)
  writeFileSync(join(pool, 'cgroup.subtree_control'), '+cpu +memory +pids')
  return pool
}

/** A caller with a bare environment (ssh, the test runner) has the same user manager at its standard place. */
function userManager(): { readonly runtimeDir: string; readonly bus: string } {
  const env = withSessionBus(process.env)
  const runtimeDir = env.XDG_RUNTIME_DIR || `/run/user/${userInfo().uid}`
  return { runtimeDir, bus: env.DBUS_SESSION_BUS_ADDRESS || `unix:path=${runtimeDir}/bus` }
}

/** The command line that runs `command` in `cgroup`, a child of a delegated scope, from wherever the caller is. */
export function joinArgv(cgroup: string, command: readonly string[]): [string, ...string[]] {
  const scope = basename(dirname(cgroup))
  return ['/bin/sh', '-c', JOIN_AND_EXEC, userManager().bus, scope, basename(cgroup), ...command]
}

/** Open the delegated scope; resolves with its cgroup directory. `onEnd` runs when it is gone. */
function openLimitPool(onEnd: () => void): Promise<string> {
  const { runtimeDir: XDG_RUNTIME_DIR, bus: DBUS_SESSION_BUS_ADDRESS } = userManager()
  const holder = spawn(
    'systemd-run',
    [
      ...['--user', '--scope', '--quiet', '--collect', `--slice=${WORKERS_SLICE}`],
      ...['--expand-environment=no', '--description=kovo bwrap worker pool'],
      // One sandbox at its memory limit must not take the others along.
      ...['-p', 'Delegate=cpu memory pids', '-p', 'OOMPolicy=continue'],
      ...['--', '/bin/sh', '-c', POOL_HOLDER],
    ],
    { env: { PATH: HOST_PATH, DBUS_SESSION_BUS_ADDRESS, XDG_RUNTIME_DIR } },
  )
  return new Promise((resolve, reject) => {
    let stderr = ''
    const refuse = (why: string) => {
      onEnd()
      const detail = `no delegated cgroup for the sandbox limits (${why})`
      reject(new WorkerSandboxStartupError('CONTAINER_LIMITS_UNSUPPORTED', detail))
    }
    holder.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
    holder.once('error', error => refuse(error.message))
    holder.once('close', code => refuse(stderr.trim() || `systemd-run exited ${code}`))
    const delegate = async (line: string): Promise<void> => {
      const dir = delegateLimits(line, holder.pid!) // `systemd-run --scope` became the shell: one pid
      // A host that cannot move a process in is refused here, not by the first sandbox's exit.
      const [command, ...args] = joinArgv(join(dir, 'holder'), ['true'])
      await run(command, args, { env: { PATH: HOST_PATH } })
      // The pool never keeps this process alive; its stdin closes with us, which ends it.
      holder.unref()
      for (const pipe of holder.stdio) if (pipe instanceof Socket) pipe.unref()
      resolve(dir)
    }
    createInterface({ input: holder.stdout }).once('line', line => {
      delegate(line).catch((error: unknown) => {
        holder.stdin.end() // ends the scope
        refuse(error instanceof Error ? error.message : String(error))
      })
    })
  })
}

let sharedPool: Promise<string> | null = null
/** This process's one pool; a failed or ended one is opened again by the next sandbox. */
function limitPool(): Promise<string> {
  if (sharedPool !== null) return sharedPool
  const opening = assertHostRunsSandboxes().then(() => openLimitPool(forget))
  function forget(): void {
    if (sharedPool === opening) sharedPool = null
  }
  opening.catch(forget)
  sharedPool = opening
  return opening
}

const codeOf = (error: unknown): string | undefined => (error as NodeJS.ErrnoException).code

/** Kill whatever still runs in the sandbox and remove its cgroup; returns once it is gone. */
async function removeCgroup(dir: string, signal: AbortSignal): Promise<void> {
  try {
    writeFileSync(join(dir, 'cgroup.kill'), '1')
    for (;;) {
      try {
        return rmdirSync(dir)
      } catch (error) {
        if (codeOf(error) !== 'EBUSY') throw error // the killed processes are not all gone yet
      }
      await sleep(5, undefined, { signal })
    }
  } catch (error) {
    if (codeOf(error) !== 'ENOENT') throw error // gone with its pool
  }
}

export interface BwrapEngine {
  /** The worker backend's `dockerRunner`: the container verbs it uses, over sandboxes. */
  readonly docker: DockerRunner
  /** The worker backend's `sessionSpawner`: start a created sandbox with its stdio attached. */
  readonly start: (name: string) => ChildProcess
  /** The command line that starts a created sandbox under its limits. */
  readonly launchArgv: (name: string) => readonly [string, ...string[]]
  /** Sandboxes started so far. */
  readonly started: () => number
}

export function createBwrapEngine(entrypoint: readonly string[] = WORKER_ENTRYPOINT): BwrapEngine {
  const sandboxes = new Map<string, { readonly spec: SandboxSpec; readonly cgroup: string }>()
  let started = 0

  const create = async (args: readonly string[]): Promise<void> => {
    const spec = parseCreate(args)
    const cgroup = join(await limitPool(), spec.name)
    mkdirSync(cgroup)
    sandboxes.set(spec.name, { spec, cgroup })
    const limits = {
      'memory.max': spec.memoryBytes,
      'memory.swap.max': spec.swapBytes,
      'cpu.max': `${Math.round(spec.cpus * CPU_PERIOD_US)} ${CPU_PERIOD_US}`,
      'pids.max': spec.pids,
    }
    for (const [file, value] of Object.entries(limits))
      writeFileSync(join(cgroup, file), `${value}`)
  }

  const launchArgv = (name: string): [string, ...string[]] => {
    const sandbox = sandboxes.get(name)
    if (!sandbox) throw new Error(`bwrap engine: no sandbox ${name}`)
    const { cgroup, spec } = sandbox
    return joinArgv(cgroup, ['bwrap', ...bwrapArgs(spec, entrypoint)])
  }

  const runOnce = async (name: string, input: string, signal: AbortSignal): Promise<string> => {
    const [command, ...args] = launchArgv(name)
    started += 1
    const running = run(command, args, {
      ...{ env: { PATH: HOST_PATH }, signal, maxBuffer: ONE_SHOT_REPLY_BYTES },
    })
    running.child.stdin?.on('error', () => {
      /* an early exit closes stdin; its exit code is the failure */
    })
    running.child.stdin?.end(input)
    return (await running).stdout
  }

  const remove = async (name: string, signal: AbortSignal): Promise<void> => {
    const sandbox = sandboxes.get(name)
    if (!sandbox) return
    await removeCgroup(sandbox.cgroup, signal)
    sandboxes.delete(name)
  }

  return {
    started: () => started,
    launchArgv,
    start: name => {
      const [command, ...args] = launchArgv(name)
      started += 1
      return spawn(command, args, {
        ...{ env: { PATH: HOST_PATH }, stdio: ['pipe', 'pipe', 'pipe'] },
      })
    },
    docker: async (args, signal, input = '') => {
      signal.throwIfAborted()
      const verb = args[0] === 'container' ? args[1] : args[0]
      switch (verb) {
        case 'create':
          await create(args.slice(2))
          return ''
        case 'start':
          return await runOnce(args.at(-1)!, input, signal)
        case 'rm':
          await remove(args.at(-1)!, signal)
          return ''
        case 'ls': // ours only: a sandbox never outlives the process that made it
          return [...sandboxes.keys()].join('\n')
        case 'version':
        case 'image': // the host's own runtime: never missing, so a failed create keeps its own reason
          return 'bubblewrap'
        default:
          throw new Error(`bwrap engine: unsupported verb ${args.slice(0, 2).join(' ')}`)
      }
    },
  }
}

export interface BwrapWorkerBackendInput {
  readonly workspace?: { readonly id: string; readonly directory: string }
  readonly runId?: string
}

export class BwrapWorkerBackend extends LinuxWorkerBackend {
  readonly #engine: BwrapEngine

  constructor(input: BwrapWorkerBackendInput = {}) {
    const engine = createBwrapEngine()
    super({
      ...input,
      ...{ image: 'bwrap', imageId: null, sourceHash: null },
      ...{ dockerRunner: engine.docker, sessionSpawner: engine.start },
    })
    this.#engine = engine
  }

  /** Activation counter of a run over this backend. */
  counters(): Readonly<Record<'bwrap.sandboxes_started', number>> {
    return { 'bwrap.sandboxes_started': this.#engine.started() }
  }
}
