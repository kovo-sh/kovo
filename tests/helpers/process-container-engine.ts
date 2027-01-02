/**
 * A container engine whose containers are host processes, behind a real `docker` executable first on `PATH` (test
 * helper: no Docker, no network). It is the external container boundary of a real `scripts/cli.ts` child process:
 *
 *   - `docker <argv>` (the shim) hands its argv to this engine over loopback (`dockerShim`); an attached session reports
 *     over the unix socket `DOCKER_HOST` names;
 *   - a worker container is the worker image's own entry (`worker/bridge.ts --session`), attached over the shim's
 *     stdio; a target container is its image's command; `exec` and `run --rm` helpers run their argv;
 *   - a mount is the host directory behind it: the container path is rewritten to that directory in every argument, env
 *     value and stdio line, since a host process has no mount namespace;
 *   - a published port is a loopback listener; an attach run's fork proxy serves a real `fork.sock` in its mounted dir,
 *     and reaches the container that holds the target address on a network the proxy joined.
 *
 * Only fixture code the calling test wrote ever runs here: never point it at a third-party app.
 */
import { randomBytes } from 'node:crypto'
import { chmodSync, lstatSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { hostname, release } from 'node:os'
import { delimiter, join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { TeardownHost } from '../../src/server/core/fx/run-scope.ts'
import {
  listenDisposable,
  listenDisposableStream,
  spawnDisposable,
  type DisposableChild,
  type SpawnDisposableOptions,
} from '../../src/server/runtime/disposable-handles.ts'
import { fromTest } from './disposable.ts'
import { loopbackApp, serveForkSocket, type ForkSocketServer } from './fork-ingress-engine.ts'
import { ATTACH_SCRIPT, shimReply } from './process-container-shim.ts'
import { templateKey } from './go-json-template.ts'
import { tetheredArgs } from './spawn-async.ts'

const WORKER_BRIDGE = fileURLToPath(new URL('../../worker/bridge.ts', import.meta.url))
const hexId = (): string => randomBytes(32).toString('hex')

interface Mount {
  readonly type: 'volume' | 'bind'
  readonly name: string
  readonly hostDir: string
  readonly target: string
  readonly readOnly: boolean
}

interface Container {
  readonly id: string
  readonly name: string
  readonly image: string
  readonly labels: Readonly<Record<string, string>>
  readonly env: readonly string[]
  readonly user: string
  readonly workdir: string
  readonly hostname: string
  readonly networkMode: string
  readonly cmd: readonly string[]
  readonly mounts: readonly Mount[]
  /** Network name -> the container's address on it. */
  readonly networks: Map<string, string>
  /** Container port -> the loopback port behind it. */
  readonly ports: Map<number, number>
  readonly published: Set<number>
  readonly createdAt: string
  state: 'created' | 'running' | 'exited'
  /** Its command stands still (`docker pause`); the engine still lists it as running. */
  paused: boolean
  process: DisposableChild | null
  /** What a fork proxy container serves. */
  ingress: ForkSocketServer | null
  /** The attached `--session` bridge's pid. */
  sessionPid: number | null
}

/** One command line an attached worker container was sent. */
export interface SessionCommand {
  readonly container: string
  /** `sticky`: a container with its own writable `/kovo-scratch`; `pooled`: a shared read-only one. */
  readonly lease: 'pooled' | 'sticky'
  readonly command: string
}

/** One container killed under the command that carried `marker`. */
export interface ShellKill extends Pick<SessionCommand, 'container' | 'lease'> {
  readonly marker: string
}

interface EngineReply {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}

/** Path rewrites: a container path and the host directory behind it (or the reverse). */
type PathPairs = readonly (readonly [from: string, to: string])[]

/** A process the shim itself runs on its own stdio: a `start --attach` worker session, or an `exec -i`. */
interface AttachReply {
  readonly attach: {
    readonly argv: readonly string[]
    readonly env: Readonly<Record<string, string>>
    readonly paths: PathPairs
    /** The worker container whose session this is (`null`: an `exec -i`). */
    readonly session: string | null
  }
}

export interface ContainerEngine {
  /**
   * `PATH` + `DOCKER_HOST` for a child process that must reach this engine, and `GLIBC_TUNABLES`: a scan forks about 160
   * `docker` calls off a 500 MB process, and huge pages for its malloc heap make each fork copy far fewer page tables
   * (a third of the scan's system time). Memory advice only; a host without `madvise` huge pages ignores it.
   */
  readonly env: Readonly<Record<'PATH' | 'DOCKER_HOST' | 'GLIBC_TUNABLES', string>>
  /** Register `image`'s rootfs: the host directory behind its workdir. */
  addImage(image: string, workdir: string, hostDir: string): void
  /** `docker run --detach` of a target the operator started; resolves with its published loopback origin. */
  runTarget(input: {
    readonly name: string
    readonly image: string
    readonly workdir: string
    readonly cmd: readonly string[]
    readonly env: Readonly<Record<string, string>>
    /** The host directory behind the named volume that is the app's data dir. */
    readonly data: { readonly hostDir: string; readonly target: string }
    readonly port: number
  }): Promise<{ readonly origin: string }>
  /** Every command sent to a worker container, in order. */
  readonly sessionCommands: readonly SessionCommand[]
  /** SIGKILL the container a command runs in, once per marker, right after the command reached it. */
  killUnder(marker: string): void
  /** A slow engine: every `rm` of a worker container is answered only once `released` settles. */
  holdSessionRemovals(released: Promise<void>): void
  /** The containers killed so far, in order. */
  readonly kills: readonly ShellKill[]
  /** Every container and volume still held that carries a Kovo lab / worker label. */
  leftovers(): readonly string[]
  /** Calls the engine refused (`argv: reason`), for a failing test's report. */
  readonly refusals: readonly string[]
}

/** `run` / `create` flags that take no value; every other `--flag` takes the next argument (or `--flag=value`). */
const BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  '--detach',
  '-d',
  '--rm',
  '--read-only',
  '--init',
  '--interactive',
  '-i',
  '--attach',
  '--force',
  '-f',
  '--all',
  '-a',
  '-aq',
  '-q',
  '--quiet',
  '--no-trunc',
  '--internal',
  '--volumes',
])

interface ParsedArgs {
  readonly flags: ReadonlyMap<string, readonly string[]>
  readonly rest: readonly string[]
}

/** Split leading flags from the positionals (`--` ends them). */
function parseArgs(args: readonly string[]): ParsedArgs {
  const flags = new Map<string, string[]>()
  const add = (k: string, v: string): void => void flags.set(k, [...(flags.get(k) ?? []), v])
  let i = 0
  for (; i < args.length; i += 1) {
    const arg = args[i]!
    if (arg === '--') return { flags, rest: args.slice(i + 1) }
    if (!arg.startsWith('-')) break
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1
    if (eq > 0) add(arg.slice(0, eq), arg.slice(eq + 1))
    else if (BOOLEAN_FLAGS.has(arg)) add(arg, '')
    else add(arg, args[(i += 1)] ?? '')
  }
  return { flags, rest: args.slice(i) }
}

const pairsOf = (values: readonly string[]): Record<string, string> =>
  Object.fromEntries(values.map(v => [v.slice(0, v.indexOf('=')), v.slice(v.indexOf('=') + 1)]))

/** `{{json .A.B}}` / `{{.A.B}}` / `{{index .A.B "k"}}` / `{{.Label "k"}}` over one document. */
function renderTemplate(format: string, doc: Readonly<Record<string, unknown>>): string {
  const at = (path: string): unknown =>
    path
      .split('.')
      .filter(Boolean)
      .reduce<unknown>(
        (v, k) => (v as Record<string, unknown> | undefined)?.[templateKey(v ?? {}, k)],
        doc,
      )
  return format.replace(/\{\{(.*?)\}\}/g, (_all, raw: string) => {
    const [head = '', ...args] = raw.trim().split(/\s+/)
    const quoted = JSON.parse(args.at(-1)?.startsWith('"') ? args.at(-1)! : '""') as string
    if (head === 'json') return JSON.stringify(at(args[0]!) ?? null)
    if (head === 'index') return String((at(args[0]!) as Record<string, unknown>)?.[quoted] ?? '')
    if (head === '.Label') return String((doc['Labels'] as Record<string, string>)[quoted] ?? '')
    const value = at(head)
    return typeof value === 'object' ? JSON.stringify(value ?? null) : String(value ?? '')
  })
}

/** Replace each `from` path with its `to` in one pass, the longest first, so no replacement is rewritten again. */
function rewritePaths(text: string, pairs: PathPairs): string {
  const to = new Map(pairs)
  const literal = (path: string): string => path.replace(/[^\w/-]/g, '\\$&')
  const froms = [...to.keys()].sort((a, b) => b.length - a.length).map(literal)
  if (froms.length === 0) return text
  return text.replace(new RegExp(froms.join('|'), 'g'), m => to.get(m)!)
}

class EngineRefusal extends Error {}

class ProcessContainerEngine implements ContainerEngine {
  readonly env: ContainerEngine['env']
  readonly sessionCommands: SessionCommand[] = []
  readonly kills: ShellKill[] = []
  readonly refusals: string[] = []
  readonly #host: TeardownHost
  readonly #dir: string
  readonly #containers = new Map<string, Container>()
  readonly #volumes = new Map<string, Readonly<Record<string, string>>>()
  /** Where the volume of a target the operator started already is. */
  readonly #liveVolumeDirs = new Map<string, string>()
  readonly #networks = new Map<string, Readonly<Record<string, string>>>()
  readonly #images = new Map<string, { readonly workdir: string; readonly hostDir: string }>()
  readonly #killMarkers = new Set<string>()
  #sessionRemovals: Promise<void> = Promise.resolve()
  #addresses = 1

  constructor(host: TeardownHost, dir: string, env: ContainerEngine['env']) {
    this.#host = host
    this.#dir = dir
    this.env = env
  }

  addImage(image: string, workdir: string, hostDir: string): void {
    this.#images.set(image, { workdir, hostDir })
  }

  killUnder(marker: string): void {
    this.#killMarkers.add(marker)
  }

  holdSessionRemovals(released: Promise<void>): void {
    this.#sessionRemovals = released
  }

  leftovers(): string[] {
    const owned = (labels: Readonly<Record<string, string>>): boolean =>
      Object.keys(labels).some(k => k.startsWith('dev.kovo.') || k.startsWith('kovo.'))
    return [
      ...[...this.#containers.values()].filter(c => owned(c.labels)).map(c => c.name),
      ...[...this.#volumes].filter(([, labels]) => owned(labels)).map(([name]) => name),
      ...[...this.#networks].filter(([, labels]) => owned(labels)).map(([name]) => name),
    ]
  }

  async runTarget(input: Parameters<ContainerEngine['runTarget']>[0]) {
    const { name, image, workdir, cmd, data, port } = input
    this.#networks.set(`${name}_default`, {})
    this.#liveVolumeDirs.set(`${name}_data`, data.hostDir)
    this.#createVolume(`${name}_data`, {})
    const env = Object.entries(input.env).flatMap(([k, v]) => ['--env', `${k}=${v}`])
    await this.#run([
      ...[
        '--detach',
        '--name',
        name,
        '--user',
        `${process.getuid?.()}:${process.getgid?.()}`,
        '--network',
        `${name}_default`,
      ],
      ...[
        '--label',
        `com.docker.compose.project=${name}`,
        '--label',
        'com.docker.compose.service=web',
      ],
      ...['--publish', `127.0.0.1:0:${port}`, '--workdir', workdir, ...env],
      ...['--mount', `type=volume,source=${name}_data,target=${data.target}`, image, ...cmd],
    ])
    const hostPort = this.#container(name).ports.get(port)
    return { origin: `http://127.0.0.1:${hostPort}` }
  }

  // ---- the shim's requests -------------------------------------------------------------------------------------------

  /** One `docker` call: the shell text its shim runs. */
  async answer(argv: readonly string[], attachScript: string): Promise<string> {
    try {
      return shimReply(await this.#dispatch(argv), attachScript)
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      this.refusals.push(`${argv.join(' ').slice(0, 300)}: ${reason}`)
      return shimReply({ code: 1, stdout: '', stderr: `${reason}\n` }, attachScript)
    }
  }

  /** What an attached session reports. */
  serve(path: string, body: Record<string, unknown>): unknown {
    switch (path) {
      case '/attached':
        this.#container(String(body['container'])).sessionPid = Number(body['pid'])
        return {}
      case '/detached': {
        const gone = this.#containers.get(String(body['container']))
        if (gone) Object.assign(gone, { sessionPid: null, state: 'exited' })
        return {}
      }
      case '/line':
        return { kill: this.#noteLine(String(body['container']), String(body['line'])) }
      default:
        throw new Error(`container engine: unknown request ${path}`)
    }
  }

  #noteLine(container: string, line: string): boolean {
    const { command } = JSON.parse(line) as { command?: string }
    if (command === undefined) return false
    const sticky = this.#container(container).mounts.some(m => m.target === '/kovo-scratch')
    const lease = sticky ? 'sticky' : 'pooled'
    this.sessionCommands.push({ container, lease, command })
    const marker = [...this.#killMarkers].find(m => command.includes(m))
    if (marker === undefined) return false
    this.#killMarkers.delete(marker)
    this.kills.push({ container, lease, marker })
    return true
  }

  // ---- argv ----------------------------------------------------------------------------------------------------------

  async #dispatch(argv: readonly string[]): Promise<EngineReply | AttachReply> {
    const ok = (stdout = ''): EngineReply => ({ code: 0, stdout, stderr: '' })
    const [first = '', ...tail] = argv
    const nested =
      first === 'container' || first === 'network' || first === 'volume' || first === 'image'
    const verb = nested && first !== 'container' ? `${first} ${tail[0]}` : nested ? tail[0]! : first
    const args = nested ? tail.slice(1) : tail
    const { flags, rest } = parseArgs(args)
    const format = (flags.get('--format') ?? flags.get('-f') ?? [''])[0]!
    switch (verb) {
      case 'info':
        return ok(
          JSON.stringify({
            Name: hostname(),
            DockerRootDir: this.#dir,
            NCPU: 4,
            SecurityOptions: ['name=seccomp,profile=builtin'],
            KernelVersion: release(),
            CgroupDriver: 'systemd',
            CgroupVersion: '2',
          }),
        )
      case 'version':
        return ok(JSON.stringify({ Server: { Components: [{ Name: 'Engine' }] } }))
      case 'create':
        return ok(`${this.#create(args).id}\n`)
      case 'run':
        return this.#run(args)
      case 'start':
        return this.#start(this.#container(rest[0]!), flags.has('--attach'))
      case 'exec':
        return this.#exec(
          this.#container(rest[0]!),
          rest.slice(1),
          flags.get('--env') ?? [],
          flags.has('-i') || flags.has('--interactive'),
        )
      case 'pause':
      case 'unpause':
        for (const name of rest) this.#setPaused(this.#container(name), verb === 'pause')
        return ok()
      case 'diff':
        return ok(this.#changedRootfs(this.#container(rest[0]!)).join(''))
      case 'stop':
      case 'kill':
      case 'rm':
        for (const name of rest) {
          if (verb === 'rm' && this.#container(name).cmd.includes('--session'))
            await this.#sessionRemovals
          await this.#stop(name, verb === 'rm')
        }
        return ok()
      case 'ps':
      case 'ls':
        return ok(this.#list(flags, verb === 'ps' && !flags.has('--format')))
      case 'inspect':
        if (format === '')
          return ok(JSON.stringify(rest.map(n => this.#document(this.#container(n)))))
        return ok(
          rest.map(n => `${renderTemplate(format, this.#document(this.#container(n)))}\n`).join(''),
        )
      case 'logs':
        return ok()
      case 'stats':
        return ok(rest.map(n => `${this.#container(n).name}\t48MiB / 2GiB\n`).join(''))
      case 'image inspect':
        return ok(`${renderTemplate(format, { Id: rest[0], Config: { Labels: {} } })}\n`)
      case 'volume create':
        this.#createVolume(rest[0]!, pairsOf(flags.get('--label') ?? []))
        return ok(`${rest[0]}\n`)
      case 'volume ls':
        return ok(
          [...this.#volumes.keys()]
            .filter(v => this.#matches(flags, v, this.#volumes.get(v)!))
            .join('\n'),
        )
      case 'volume inspect':
        return ok(rest.map(n => `${renderTemplate(format, this.#volumeDocument(n))}\n`).join(''))
      case 'volume rm':
        for (const name of rest) {
          if (this.#liveVolumeDirs.has(name))
            throw new EngineRefusal(`the live volume ${name} is not Kovo's to remove`)
          this.#volumes.delete(name)
          rmSync(this.#volumeDir(name), { recursive: true, force: true })
        }
        return ok()
      case 'network create':
        this.#networks.set(rest[0]!, pairsOf(flags.get('--label') ?? []))
        return ok(`${hexId()}\n`)
      case 'network ls':
        return ok(
          [...this.#networks.keys()]
            .filter(n => this.#matches(flags, n, this.#networks.get(n)!))
            .join('\n'),
        )
      case 'network rm':
        for (const name of rest) this.#networks.delete(name)
        return ok()
      case 'network connect':
        this.#container(rest[1]!).networks.set(rest[0]!, this.#address())
        return ok()
      case 'network disconnect':
        this.#containers.get(rest[1]!)?.networks.delete(rest[0]!)
        return ok()
      case 'network inspect':
        return ok(rest.map(n => `${renderTemplate(format, this.#networkDocument(n))}\n`).join(''))
      default:
        throw new EngineRefusal(`fixture engine has no "docker ${verb}"`)
    }
  }

  #container(ref: string): Container {
    const found =
      this.#containers.get(ref) ?? [...this.#containers.values()].find(c => c.id.startsWith(ref))
    if (!found) throw new EngineRefusal(`Error response from daemon: No such container: ${ref}`)
    return found
  }

  #address(): string {
    return `10.77.0.${(this.#addresses += 1)}`
  }

  #volumeDir(name: string): string {
    return this.#liveVolumeDirs.get(name) ?? join(this.#dir, 'volumes', name)
  }

  #createVolume(name: string, labels: Readonly<Record<string, string>>): void {
    this.#volumes.set(name, labels)
    mkdirSync(this.#volumeDir(name), { recursive: true })
  }

  #mountOf(spec: string): Mount[] {
    const parts = spec.split(',')
    const fields = pairsOf(parts.filter(p => p.includes('=')))
    const type = fields['type']
    if (type !== 'volume' && type !== 'bind') return [] // a tmpfs is the host's own /tmp
    const name = fields['source'] ?? fields['src'] ?? ''
    const root = type === 'volume' ? this.#volumeDir(name) : name
    const target = fields['target'] ?? fields['dst'] ?? ''
    const hostDir = join(root, fields['volume-subpath'] ?? '')
    return [{ type, name, hostDir, target, readOnly: parts.includes('readonly') }]
  }

  #create(args: readonly string[]): Container {
    const { flags, rest } = parseArgs(args)
    const [image = '', ...cmd] = rest
    // As the real engines do: `--entrypoint ''` clears the entrypoint, so the command runs on its own.
    const entrypoint = (flags.get('--entrypoint') ?? []).filter(head => head !== '')
    const id = hexId()
    const network = flags.get('--network')?.[0] ?? 'none'
    const container: Container = {
      id,
      name: flags.get('--name')?.[0] ?? `helper-${id.slice(0, 12)}`,
      image,
      labels: pairsOf(flags.get('--label') ?? []),
      env: [...(flags.get('--env') ?? []), ...(flags.get('-e') ?? [])],
      user: flags.get('--user')?.[0] ?? '',
      workdir: flags.get('--workdir')?.[0] ?? '',
      hostname: flags.get('--hostname')?.[0] ?? id.slice(0, 12),
      networkMode: network,
      cmd: [...entrypoint, ...cmd],
      mounts: (flags.get('--mount') ?? []).flatMap(spec => this.#mountOf(spec)),
      networks: new Map(network === 'none' ? [] : [[network, this.#address()]]),
      ports: new Map(),
      published: new Set((flags.get('--publish') ?? []).map(p => Number(p.split(':').at(-1)))),
      createdAt: new Date().toISOString(),
      state: 'created',
      paused: false,
      process: null,
      ingress: null,
      sessionPid: null,
    }
    this.#containers.set(container.name, container)
    return container
  }

  async #run(args: readonly string[]): Promise<EngineReply | AttachReply> {
    const { flags } = parseArgs(args)
    const container = this.#create(args)
    if (!flags.has('--detach') && !flags.has('-d')) {
      try {
        return await this.#exec(container, container.cmd, [], false)
      } finally {
        this.#containers.delete(container.name)
      }
    }
    container.state = 'running'
    if (container.name.startsWith('kovo-lab-attachproxy-')) await this.#serveForks(container)
    else if (container.cmd[0] === 'sleep') this.#idle(container)
    else await this.#boot(container)
    return { code: 0, stdout: `${container.id}\n`, stderr: '' }
  }

  /** An attach run's proxy: `fork.sock` in its mounted dir, relaying to the containers on the networks it joined. */
  async #serveForks(proxy: Container): Promise<void> {
    const dir = proxy.mounts.find(m => m.target === '/kovo-proxy')?.hostDir
    if (dir === undefined) throw new EngineRefusal(`${proxy.name} mounts no proxy dir`)
    proxy.ingress = await serveForkSocket(this.#host, dir, target => {
      const [address, port] = target.split(':')
      const app = [...this.#containers.values()].find(c =>
        [...c.networks].some(([net, ip]) => ip === address && proxy.networks.has(net)),
      )
      const hostPort = app?.ports.get(Number(port))
      return hostPort === undefined ? undefined : loopbackApp(hostPort)
    })
  }

  /** Every process the engine starts: it dies with the test (`t.after`) and with the test's process (`tetheredArgs`). */
  #spawnTethered(
    file: string,
    args: readonly string[],
    opts: Pick<SpawnDisposableOptions, 'cwd' | 'env'>,
    stderr: 'pipe' | 'inherit',
  ): DisposableChild {
    return spawnDisposable(this.#host, '/bin/sh', tetheredArgs(file, args), {
      ...opts,
      stdio: ['pipe', 'pipe', stderr],
    })
  }

  /** A container that only stands by for its `exec`s: it serves nothing. */
  #idle(container: Container): void {
    const [file = '', ...args] = container.cmd
    const env = { PATH: process.env.PATH ?? '' }
    container.process = this.#spawnTethered(file, args, { env }, 'inherit')
    container.process.child.once('exit', () => Object.assign(container, { state: 'exited' }))
  }

  /** Run a target image's command: the fixture app prints its loopback port once it listens. */
  async #boot(container: Container): Promise<void> {
    const image = this.#images.get(container.image)
    if (!image) throw new EngineRefusal(`No such image: ${container.image}`)
    const env = pairsOf(container.env.map(e => this.#inHost(container, e)))
    const [bin = '', ...args] = container.cmd
    const file = bin === 'node' ? process.execPath : bin
    const appEnv = { PATH: process.env.PATH ?? '', ...env, PORT: '0' }
    const running = this.#spawnTethered(file, args, { cwd: image.hostDir, env: appEnv }, 'inherit')
    const { child } = running
    container.process = running
    child.once('exit', () => Object.assign(container, { state: 'exited', paused: false }))
    const port = await new Promise<number>((resolve, reject) => {
      child.stdout!.setEncoding('utf8').once('data', (line: string) => resolve(Number(line)))
      child.once('exit', code => reject(new EngineRefusal(`target exited ${code} on boot`)))
    })
    container.ports.set(Number(env['PORT']), port)
  }

  #start(container: Container, attach: boolean): AttachReply | EngineReply {
    if (!attach) throw new EngineRefusal('fixture engine starts only attached sessions')
    container.state = 'running'
    const mounts = container.mounts.map(m => [m.target, m.hostDir] as const)
    // A worker empties its writable mounts and looks at its processes: it must never see the host's own.
    const own = (name: string): string => {
      const dir = join(this.#dir, name, container.name)
      mkdirSync(dir, { recursive: true })
      return dir
    }
    const tmp = own('tmp')
    const kernelMounts = [
      ['/tmp/', `${tmp}/`],
      ['/dev/shm/', `${own('session-shm')}/`],
      ['/proc/', `${own('session-proc')}/`],
    ] as const
    const env = pairsOf(container.env.map(e => this.#inHost(container, e)))
    const ipc = mounts.find(([target]) => target === '/kovo-ipc')?.[1]
    const scratch = mounts.find(([target]) => target === '/kovo-scratch')?.[1]
    const repos = mounts.find(([target]) => target === '/repos')?.[1]
    return {
      attach: {
        argv: [process.execPath, WORKER_BRIDGE, ...container.cmd],
        env: {
          ...env,
          PATH: process.env.PATH ?? '',
          ...(ipc ? { KOVO_IPC_DIR: ipc } : {}),
          ...(repos ? { KOVO_REPO: repos } : {}),
          KOVO_SCRATCH: scratch ?? join(tmp, 'kovo-scratch'),
        },
        paths: [...mounts, ...kernelMounts],
        session: container.name,
      },
    }
  }

  /** Every container path a host directory stands behind: its mounts, its image's workdir and its own `/dev/shm`. */
  #pathsOf(container: Container): PathPairs {
    const image = this.#images.get(container.image)
    const shm = join(this.#dir, 'shm', container.id.slice(0, 12))
    mkdirSync(shm, { recursive: true })
    const paths: PathPairs = [
      ...container.mounts.map(m => [m.target, m.hostDir] as const),
      ...(image ? [[image.workdir, image.hostDir] as const] : []),
      ['/dev/shm', shm],
    ]
    // The SQLite client passes a file name inside SQL as its hex bytes (`CAST(X'..' AS TEXT)`).
    const hex = (path: string): string => Buffer.from(path).toString('hex')
    return [...paths, ...paths.map(([a, b]) => [hex(a), hex(b)] as const)]
  }

  /** `text` with every container path as the host directory behind it (one pass: a host path is never rewritten). */
  #inHost(container: Container, text: string): string {
    return rewritePaths(text, this.#pathsOf(container))
  }

  async #exec(
    container: Container,
    argv: readonly string[],
    extraEnv: readonly string[],
    interactive: boolean,
  ): Promise<EngineReply | AttachReply> {
    if (container.paused)
      throw new EngineRefusal(
        `Error response from daemon: Container ${container.name} is paused, unpause the container before exec`,
      )
    const [bin = '', ...args] = argv.map(a => this.#inHost(container, a))
    const given = pairsOf(extraEnv.map(e => this.#inHost(container, e)))
    const env = { PATH: process.env.PATH ?? '', ...given }
    const file = bin === 'node' ? process.execPath : bin
    const paths = this.#pathsOf(container)
    if (interactive) return { attach: { argv: [file, ...args], env, paths, session: null } }
    return new Promise(resolve => {
      const { child } = this.#spawnTethered(file, args, { env }, 'pipe')
      let stdout = ''
      let stderr = ''
      child.stdout!.setEncoding('utf8').on('data', (c: string) => (stdout += c))
      child.stderr!.setEncoding('utf8').on('data', (c: string) => (stderr += c))
      const inContainer = paths.map(([target, dir]) => [dir, target] as const)
      const back = (text: string): string => rewritePaths(text, inContainer)
      child.once('error', e => resolve({ code: 127, stdout: '', stderr: `${e.message}\n` }))
      child.once('close', code =>
        resolve({ code: code ?? 137, stdout: back(stdout), stderr: back(stderr) }),
      )
    })
  }

  /**
   * Stop or continue a target's own process, refused as the real engines refuse it. Its tether runs on (`tetheredArgs`),
   * so a paused target still dies with the test's process.
   */
  #setPaused(container: Container, paused: boolean): void {
    const { id, process: target } = container
    if (container.state !== 'running' || target?.child.pid === undefined)
      throw new EngineRefusal(`Error response from daemon: container ${id} is not running`)
    if (container.paused === paused)
      throw new EngineRefusal(
        `Error response from daemon: Container ${id} is ${paused ? 'already' : 'not'} paused`,
      )
    process.kill(target.child.pid, paused ? 'SIGSTOP' : 'SIGCONT')
    container.paused = paused
  }

  /**
   * What changed in the root file system of `container` since it was made, its mounts left out: all a host process has of
   * one is the directory of its image. Every change reads as `C`; an engine without `commit` then refuses to freeze it.
   */
  #changedRootfs({ image, mounts, createdAt }: Container): string[] {
    const rootfs = this.#images.get(image)
    if (rootfs === undefined) return []
    const mounted = new Set(mounts.flatMap(({ target, hostDir }) => [target, hostDir]))
    const since = Date.parse(createdAt)
    const changedIn = (hostPath: string, path: string): string[] => {
      if (mounted.has(hostPath) || mounted.has(path)) return []
      const stat = lstatSync(hostPath)
      const below = stat.isDirectory()
        ? readdirSync(hostPath).flatMap(name => changedIn(join(hostPath, name), join(path, name)))
        : []
      return [...(stat.mtimeMs > since ? [`C ${path}\n`] : []), ...below]
    }
    return changedIn(rootfs.hostDir, rootfs.workdir)
  }

  async #stop(ref: string, remove: boolean): Promise<void> {
    const container = this.#container(ref)
    await container.process?.killGroup('SIGKILL')
    await container.ingress?.close()
    if (container.sessionPid !== null) {
      try {
        process.kill(container.sessionPid, 'SIGKILL')
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error
      }
    }
    container.state = 'exited'
    container.paused = false
    if (remove) this.#containers.delete(container.name)
  }

  #matches(
    flags: ParsedArgs['flags'],
    name: string,
    labels: Readonly<Record<string, string>>,
    status?: string,
  ): boolean {
    const wanted = pairsOf(flags.get('--filter') ?? [])
    const statuses = (flags.get('--filter') ?? []).filter(f => f.startsWith('status='))
    if (statuses.length > 0 && !statuses.includes(`status=${status}`)) return false
    if (wanted['name'] !== undefined && !name.includes(wanted['name'])) return false
    return (flags.get('--filter') ?? [])
      .filter(f => f.startsWith('label='))
      .map(f => f.slice('label='.length))
      .every(l => {
        const eq = l.indexOf('=')
        return eq < 0 ? l in labels : labels[l.slice(0, eq)] === l.slice(eq + 1)
      })
  }

  #list(flags: ParsedArgs['flags'], idsOnly: boolean): string {
    const all = flags.has('--all') || flags.has('-a') || flags.has('-aq')
    const format = flags.get('--format')?.[0] ?? '{{.ID}}'
    return [...this.#containers.values()]
      .filter(
        c => (all || c.state === 'running') && this.#matches(flags, c.name, c.labels, c.state),
      )
      .map(c =>
        renderTemplate(idsOnly ? '{{.ID}}' : format, {
          ID: c.id,
          Names: c.name,
          Labels: c.labels,
          CreatedAt: c.createdAt,
          State: c.state,
          Image: c.image,
        }),
      )
      .map(row => `${row}\n`)
      .join('')
  }

  #document(c: Container): Record<string, unknown> {
    const binding = (port: number): unknown =>
      c.published.has(port) ? [{ HostIp: '127.0.0.1', HostPort: String(c.ports.get(port)) }] : null
    return {
      Id: c.id,
      Name: `/${c.name}`,
      Image: c.image,
      Created: c.createdAt,
      RestartCount: 0,
      State: {
        Status: c.paused ? 'paused' : c.state,
        Running: c.state === 'running',
        Paused: c.paused,
        Restarting: false,
        ExitCode: 0,
        Pid: c.process?.child.pid ?? 0,
        StartedAt: c.createdAt,
        FinishedAt: '0001-01-01T00:00:00Z',
      },
      Config: {
        Hostname: c.hostname,
        Domainname: '',
        Image: c.image,
        Env: c.env,
        Labels: c.labels,
        User: c.user,
        WorkingDir: c.workdir,
        Entrypoint: null,
        Cmd: c.cmd,
        Volumes: null,
      },
      HostConfig: {
        NetworkMode: c.networkMode,
        Tmpfs: null,
        ReadonlyRootfs: false,
        IpcMode: 'private',
        LogConfig: { Type: 'json-file' },
      },
      Mounts: c.mounts.map(m => ({
        Type: m.type,
        ...(m.type === 'volume' ? { Name: m.name } : {}),
        Source: m.hostDir,
        Destination: m.target,
        RW: !m.readOnly,
      })),
      NetworkSettings: {
        Ports: Object.fromEntries([...c.ports.keys()].map(p => [`${p}/tcp`, binding(p)])),
        Networks: Object.fromEntries(
          [...c.networks].map(([name, ip]) => [
            name,
            { NetworkID: name, IPAddress: ip, Aliases: [c.name], DNSNames: [c.name] },
          ]),
        ),
      },
    }
  }

  #volumeDocument(name: string): Record<string, unknown> {
    const labels = this.#volumes.get(name)
    if (!labels) throw new EngineRefusal(`Error response from daemon: get ${name}: no such volume`)
    const Mountpoint = this.#volumeDir(name)
    return { Name: name, Driver: 'local', Mountpoint, Labels: labels, Options: null }
  }

  #networkDocument(name: string): Record<string, unknown> {
    if (!this.#networks.has(name)) throw new EngineRefusal(`Error: No such network: ${name}`)
    const members = [...this.#containers.values()].filter(c => c.networks.has(name))
    return {
      Name: name,
      Id: name,
      Labels: this.#networks.get(name),
      Containers: Object.fromEntries(
        members.map(c => [c.id, { Name: c.name, IPv4Address: `${c.networks.get(name)}/16` }]),
      ),
    }
  }
}

/**
 * The `docker` executable: bash alone, since one scan makes about 160 calls and a `curl` per call cost more CPU than all
 * the engine's answers. The request is `token`, the argument count and the arguments, each ending in NUL; the reply is
 * its byte length, a space and the shell text to run. `token` keeps every other local process off the loopback port.
 */
const dockerShim = (port: number, token: string): string => `#!/usr/bin/env bash
fail() { echo 'docker: no answer from the test container engine' >&2; exit 125; }
{ exec 9<>/dev/tcp/127.0.0.1/${port}; } 2>/dev/null || fail
printf '%s\\0' ${token} "$#" "$@" >&9 || fail
read -r -d ' ' size <&9 || fail
LC_ALL=C IFS= read -r -N "$size" reply <&9 || fail
exec 9>&-
eval "$reply"
`

/** The argv of one whole shim request (`null`: more bytes to come); another process's request is refused. */
function shimRequest(bytes: Buffer, token: string): string[] | null {
  if (bytes.at(-1) !== 0) return null
  const [sent, count, ...argv] = bytes.toString('utf8').split('\0').slice(0, -1)
  if (sent !== token) throw new EngineRefusal('a docker call without the shim token')
  return count !== undefined && argv.length === Number(count) ? argv : null
}

/** Answer the shim's calls on a loopback port; resolves with the shim that dials it. */
async function serveShim(
  host: TeardownHost,
  engine: ProcessContainerEngine,
  attachScript: string,
): Promise<string> {
  const token = hexId()
  const onCall = (socket: Socket): void => {
    const chunks: Buffer[] = []
    // A killed `docker` drops its connection: its call still runs, and nobody reads the answer.
    socket.on('error', () => undefined)
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk)
      try {
        const argv = shimRequest(Buffer.concat(chunks), token)
        if (argv === null) return
        void engine
          .answer(argv, attachScript)
          .then(text => socket.end(`${Buffer.byteLength(text)} ${text}`))
      } catch (error) {
        engine.refusals.push(String(error))
        socket.destroy()
      }
    })
  }
  const listener = await listenDisposableStream(host, onCall, { port: 0 })
  if (listener.kind !== 'tcp') throw new Error('container engine: the shim needs a loopback port')
  return dockerShim(listener.port, token)
}

async function bodyOf(req: IncomingMessage): Promise<string> {
  let text = ''
  for await (const chunk of req.setEncoding('utf8')) text += chunk
  return text
}

/** Start an engine under `dir` (short: it holds unix sockets); every container dies with the test. */
export async function startProcessContainerEngine(
  t: Pick<TestContext, 'after'>,
  dir: string,
): Promise<ContainerEngine> {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const attachScript = join(dir, 'docker-attach.cjs')
  writeFileSync(attachScript, ATTACH_SCRIPT)
  const socketPath = join(dir, 'engine.sock')
  const host = fromTest(t)
  const engine = new ProcessContainerEngine(host, dir, {
    PATH: [bin, process.env.PATH ?? ''].join(delimiter),
    DOCKER_HOST: `unix://${socketPath}`,
    GLIBC_TUNABLES: 'glibc.malloc.hugetlb=1',
  })
  const shim = join(bin, 'docker')
  writeFileSync(shim, await serveShim(host, engine, attachScript))
  chmodSync(shim, 0o700)
  await listenDisposable(
    host,
    (req, res) => {
      if (req.url === '/_ping') return void res.end('OK') // the server's own `/health` asks
      void bodyOf(req)
        .then(body => JSON.stringify(engine.serve(req.url ?? '', JSON.parse(body))))
        .then(
          out => res.end(out),
          (error: unknown) => {
            engine.refusals.push(String(error))
            res.destroy()
          },
        )
    },
    { socketPath },
  )
  return engine
}
