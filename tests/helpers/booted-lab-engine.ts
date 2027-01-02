/**
 * A stateful fake container engine for a full `LabRunner.startLabTarget` boot: it answers `ps` / `inspect` from the
 * containers the runner's own `docker run` argvs launched (their labels, env and image), so whatever reads the engine
 * afterwards sees the lab Kovo planned. The lab proxy it starts is a real unix-socket HTTP server answering 200.
 *
 * With `app`, the lab and every copy of it run that app: each start of its container is a new process of it on a loopback
 * port, so its memory is gone after a restart. The proxy relays to it (`fork.sock` by the address in the target file), and
 * {@link Launched.fetchOut} leaves a container through the proxy's egress listener, under the address it has.
 */
import { hostname, tmpdir } from 'node:os'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import { templateKey } from './go-json-template.ts'
import { sqliteFiles } from './sqlite-archives.ts'
import { wholeInspect } from './whole-inspect.ts'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { RequestListener, Server } from 'node:http'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import type { LabRunner } from '../../src/server/lab-runner.ts'
import type {
  LabTargetHandle,
  StartLabTargetParams,
} from '../../src/server/runtime/lab/lab-runner-types.ts'
import { listenDisposableStream } from '../../src/server/runtime/disposable-handles.ts'
import {
  LAB_EGRESS_PREAMBLE_HOST,
  LAB_EGRESS_SINK_SOCKET_FILE,
} from '../../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import { fromTest } from './disposable.ts'
import { loopbackApp, serveForkSocket } from './fork-ingress-engine.ts'
import { readableMountsOfArgs } from '../../src/server/runtime/lab/lab-fork-mount-argv.ts'

export interface Launched {
  readonly id: string
  readonly name: string
  readonly labels: Readonly<Record<string, string>>
  readonly env: readonly string[]
  /** The network it was launched on. */
  readonly network: string
  /** Every network it is on, with its address and the names it answers there. */
  readonly endpoints: Map<string, { readonly ip: string; readonly aliases: readonly string[] }>
  /** `null` while it runs. */
  exitCode: number | null
  /** What `inspect .Mounts` lists: the mounts of its launch, and what a test adds (an image `VOLUME` no argv shows). */
  readonly mounts: Readonly<Record<string, unknown>>[]
  /** What `inspect .HostConfig` says of its rootfs: as launched, until a test changes it. */
  readonlyRootfs: boolean
  /** The `--tmpfs` specs it was launched with. */
  readonly tmpfs: readonly string[]
  /** What `exec <ctr> find` lists, each path only when a root it was given holds it: nothing until a test adds one. */
  readonly files: string[]
  /** Whether a freeze holds it. */
  paused: boolean
  /** How often it was started. */
  boots: number
  /** The host's own process that stands for it. */
  pid: number
  /** Fetch `url` the way its app reaches the host: through the egress listener of the lab's proxy. */
  fetchOut(url: string): Promise<string>
}

export interface BootedLabEngine {
  readonly docker: DockerRunner
  readonly listSqliteFiles: DbPlantExecutor['listSqliteFiles']
  /** The launched container of compose / lab service `service`. */
  containerOf(service: string): Launched
  /** The container the lab launched for its own `role`, no part of the target. */
  relayOf(role: string): Launched
  /** What the target answers through the lab proxy (200 until a test changes it); a lab that runs an `app` asks that. */
  status: number
}

/** The app of a lab: what one process of it, just started in container `self`, answers. */
export type LabApp = (self: Launched) => RequestListener

export interface BootedLabEngineOptions {
  readonly app?: LabApp
  /** The process of this host that stands for a container; absent: a made-up one, another after each start. */
  readonly pid?: number
}

const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((arg, i) => (argv[i - 1] === flag ? [arg] : []))

const launchedMounts = (argv: readonly string[]) => {
  const flags = argv.flatMap((arg, i) =>
    ['--mount', '--volume', '-v'].includes(arg) ? [arg, argv[i + 1] ?? ''] : [],
  )
  return readableMountsOfArgs(flags).map(({ target: Destination, readOnly, ...mount }) => ({
    ...(mount.kind === 'volume' ? { Type: 'volume', Name: mount.name } : {}),
    ...(mount.kind === 'bind' ? { Type: 'bind', Source: mount.source } : {}),
    ...{ Destination, RW: !readOnly },
  }))
}

const PROXY_SOURCE = 'type=bind,source='

const documentOf = (c: Launched): Record<string, unknown> =>
  wholeInspect({
    Id: c.id,
    Name: `/${c.name}`,
    RestartCount: 0,
    State: {
      Status: c.exitCode === null ? 'running' : 'exited',
      Running: c.exitCode === null,
      Restarting: false,
      Paused: c.paused,
      Pid: c.pid,
      ExitCode: c.exitCode ?? 0,
      StartedAt: `2026-01-01T00:00:0${c.boots - 1}Z`,
    },
    Config: { Env: c.env, WorkingDir: '/', Labels: c.labels },
    HostConfig: {
      ReadonlyRootfs: c.readonlyRootfs,
      IpcMode: 'private',
      Tmpfs: Object.fromEntries(
        c.tmpfs.map(spec => {
          const [target = '', ...options] = spec.split(':')
          return [target, options.join(':')]
        }),
      ),
    },
    Mounts: c.mounts,
    NetworkSettings: {
      Networks: Object.fromEntries(
        [...c.endpoints].map(([network, { ip, aliases }]) => [
          network,
          { NetworkID: network, Aliases: aliases, IPAddress: ip },
        ]),
      ),
    },
  })

/** One `ps` row in the asked `--format`; a label the container lacks prints empty, as an engine prints it. */
const listedRow = (c: Launched, format: string): string =>
  format.replace(/\{\{(.*?)\}\}/g, (field: string, expr: string) => {
    if (expr === '.ID') return c.id
    if (expr === '.Names') return c.name
    const label = /^\.Label "(.*)"$/.exec(expr)?.[1]
    if (label === undefined) throw new Error(`booted lab engine: unsupported ps field ${field}`)
    return c.labels[label] ?? ''
  })

export function bootedLabEngine(
  t: Pick<TestContext, 'after'>,
  { app, pid }: BootedLabEngineOptions = {},
): BootedLabEngine {
  const containers = new Map<string, Launched>()
  const proxies: Server[] = []
  /** The listener of each running app, by its container's id. */
  const apps = new Map<string, Server>()
  let launches = 0
  let proxyDir = ''
  const closed = async (server: Server): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(done => server.close(() => done()))
  }
  t.after(async () => void (await Promise.all([...proxies, ...apps.values()].map(closed))))

  const find = (ref: string): Launched => {
    const found = [...containers.values()].find(c => c.name === ref || c.id === ref)
    if (found === undefined) throw new Error(`Error: No such container: ${ref}`)
    return found
  }
  let addresses = 4
  const attach = (c: Launched, network: string, argv: readonly string[]): void => {
    const ip = flagValues(argv, '--ip')[0] ?? `10.88.0.${++addresses}`
    c.endpoints.set(network, {
      ip,
      aliases: [...flagValues(argv, '--network-alias'), ...flagValues(argv, '--alias')],
    })
  }

  const start = async (c: Launched): Promise<void> => {
    c.boots += 1
    c.exitCode = null
    c.pid = pid ?? 4241 + c.boots
    const role = c.labels['dev.kovo.role']
    if (app === undefined || (role !== undefined && role !== 'fork')) return
    const server = createServer(app(c))
    await new Promise<void>(up => server.listen(0, '127.0.0.1', up))
    apps.set(c.id, server)
  }
  const stop = async (c: Launched): Promise<void> => {
    c.exitCode = 137
    const server = apps.get(c.id)
    apps.delete(c.id)
    if (server !== undefined) await closed(server)
  }
  const appAt = (c: Launched | undefined) => {
    const at = apps.get(c?.id ?? '')?.address()
    return at !== null && typeof at === 'object' ? loopbackApp(at.port) : undefined
  }
  const serveProxy = async (dir: string): Promise<void> => {
    proxyDir = dir
    if (app !== undefined) {
      const host = fromTest(t)
      const live = (client: Socket): void => {
        const to = appAt(
          [...containers.values()].find(c => c.labels['dev.kovo.role'] === undefined),
        )
        if (to?.kind !== 'loopback') return void client.destroy()
        const upstream = connect({ host: to.host, port: to.port, allowHalfOpen: true })
        upstream.on('error', () => client.destroy())
        client.on('error', () => upstream.destroy())
        client.pipe(upstream).pipe(client)
      }
      await listenDisposableStream(host, live, { socketPath: join(dir, 'proxy.sock') })
      await serveForkSocket(host, dir, target => {
        const ip = target.slice(0, target.lastIndexOf(':'))
        return appAt(
          [...containers.values()].find(c => [...c.endpoints.values()].some(e => e.ip === ip)),
        )
      })
      return
    }
    for (const file of ['proxy.sock', 'fork.sock']) {
      const server = createServer((_req, res) => res.writeHead(engine.status).end('ok'))
      await new Promise<void>(up => server.listen(join(dir, file), up))
      proxies.push(server)
    }
  }

  const launch = async (argv: readonly string[]): Promise<string> => {
    const name = flagValues(argv, '--name')[0] ?? ''
    const id = (++launches).toString(16).padStart(64, '0')
    const labels = Object.fromEntries(
      flagValues(argv, '--label').map(l => [
        l.slice(0, l.indexOf('=')),
        l.slice(l.indexOf('=') + 1),
      ]),
    )
    const network = flagValues(argv, '--network')[0] ?? 'none'
    const launched: Launched = {
      ...{ id, name, labels, network, boots: 0, pid: 0, exitCode: 0, paused: false },
      env: flagValues(argv, '-e'),
      endpoints: new Map(),
      mounts: launchedMounts(argv),
      readonlyRootfs: argv.includes('--read-only'),
      tmpfs: flagValues(argv, '--tmpfs'),
      files: [],
      fetchOut: url => fetchOut(launched, url),
    }
    attach(launched, network, argv)
    containers.set(name, launched)
    if (argv[0] === 'run') await start(launched)
    if (labels['dev.kovo.role'] === 'proxy') {
      const mount = argv.find(arg => arg.startsWith(PROXY_SOURCE)) ?? ''
      await serveProxy(mount.slice(PROXY_SOURCE.length, mount.indexOf(',target=')))
    }
    return id
  }

  /** What the proxy does for a container that dials its egress listener: it names the address it saw, then relays. */
  const fetchOut = (c: Launched, url: string): Promise<string> =>
    new Promise((resolve, reject) => {
      const { pathname, search } = new URL(url)
      const [endpoint] = c.endpoints.values()
      const socket = connect(join(proxyDir, LAB_EGRESS_SINK_SOCKET_FILE))
      let text = ''
      socket.on('data', chunk => (text += chunk.toString('utf8')))
      socket.on('error', reject).on('close', () => resolve(text))
      socket.write(
        `CONNECT ${endpoint?.ip ?? ''}:40000 HTTP/1.1\r\nHost: ${LAB_EGRESS_PREAMBLE_HOST}\r\n\r\n` +
          `GET ${pathname}${search} HTTP/1.1\r\nHost: kovo-egress\r\nConnection: close\r\n\r\n`,
      )
    })

  const inspect = (argv: readonly string[]): string => {
    const found = find(argv.at(-1) ?? '')
    if (argv.some(arg => arg.includes('.IPAddress'))) return '10.88.0.5'
    const doc = documentOf(found)
    const at = (path: string): unknown =>
      path
        .split('.')
        .filter(key => key !== '')
        .reduce<unknown>(
          (value, key) => (value as Record<string, unknown>)[templateKey(value as object, key)],
          doc,
        )
    const format = argv.find(arg => arg.includes('{{')) ?? '{{json .}}'
    return format.replace(
      /\{\{(json )?\.([\w.]*)\}\}/g,
      (_all, json: string | undefined, path: string) =>
        json === undefined ? String(at(path)) : JSON.stringify(at(path)),
    )
  }

  const docker: DockerRunner = async args => {
    const [verb, sub] = args
    const last = args.at(-1) ?? ''
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n'
    if (verb === 'run' || verb === 'create') return launch(args)
    if (verb === 'info') return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    if (verb === 'ps') {
      const labels = flagValues(args, '--filter').map(f => f.slice('label='.length))
      const all = args.some(arg => arg === '--all' || arg === '-a' || arg === '-aq')
      return [...containers.values()]
        .filter(c => all || c.exitCode === null)
        .filter(c =>
          labels.every(l => Object.entries(c.labels).some(([k, v]) => l === `${k}=${v}`)),
        )
        .map(c => listedRow(c, flagValues(args, '--format')[0] ?? '{{.ID}}'))
        .join('\n')
    }
    const ids = verb === 'inspect' ? args.slice(1).filter(arg => /^[0-9a-f]{64}$/.test(arg)) : []
    if (ids.length > 0 && !args.includes('--format'))
      return JSON.stringify(ids.map(id => JSON.parse(inspect([id])) as unknown))
    if (verb === 'inspect') {
      // `inspect --type container --format <format> <name...>`: a line for each.
      const names = args[3] === '--format' ? args.slice(5) : []
      if (names.length < 2) return inspect(args)
      return names.map(name => `${inspect([...args.slice(0, 5), name])}\n`).join('')
    }
    if (verb === 'network' && sub === 'inspect' && args.includes('{{json .Containers}}')) {
      const members = [...containers.values()].filter(
        c => c.endpoints.has(last) && c.exitCode === null,
      )
      return JSON.stringify(
        Object.fromEntries(
          members.map(c => [
            c.id,
            { Name: c.name, IPv4Address: `${c.endpoints.get(last)?.ip ?? ''}/28` },
          ]),
        ),
      )
    }
    if (verb === 'network' && sub === 'connect') attach(find(last), args.at(-2) ?? '', args)
    if (verb === 'network' && sub === 'disconnect') find(last).endpoints.delete(args.at(-2) ?? '')
    if (verb === 'start') await start(find(last))
    if (verb === 'stop' || (verb === 'container' && sub === 'stop')) await stop(find(last))
    if (verb === 'pause' || verb === 'unpause')
      for (const c of containers.values()) if (args.includes(c.id)) c.paused = verb === 'pause'
    if (verb === 'container' && sub === 'rm')
      for (const name of args) {
        const gone = containers.get(name)
        if (gone !== undefined) await stop(gone)
        containers.delete(name)
      }
    return ''
  }

  const engine: BootedLabEngine = {
    status: 200,
    docker,
    listSqliteFiles: async (query, signal) => {
      const asked = query.argv.find(arg => /^[0-9a-f]{64}(:|$)/.test(arg))?.slice(0, 64)
      const { files = [] } = [...containers.values()].find(c => c.id === asked) ?? {}
      return sqliteFiles(files)(query, signal)
    },
    containerOf: service => {
      const found = [...containers.values()].find(
        c => c.labels['dev.kovo.service'] === service && c.labels['dev.kovo.role'] === undefined,
      )
      if (found === undefined) throw new Error(`the lab launched no service ${service}`)
      return found
    },
    relayOf: role => {
      const found = [...containers.values()].find(c => c.labels['dev.kovo.role'] === role)
      if (found === undefined) throw new Error(`the lab launched no ${role}`)
      return found
    },
  }
  return engine
}

/** Boots a lab of the one service `web` under `runId`, from a checkout it writes into `dir`. */
export async function startWebLab(
  runner: Pick<LabRunner, 'startLabTarget'>,
  dir: string,
  lab: Pick<StartLabTargetParams, 'runId' | 'storage' | 'fsSentinelMount'>,
): Promise<LabTargetHandle> {
  const repoDir = join(dir, 'repo')
  mkdirSync(repoDir, { recursive: true })
  writeFileSync(join(repoDir, 'server.js'), '')
  const web = { image: 'node:24-bookworm-slim', command: 'node /app/server.js', expose: ['8080'] }
  writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify({ services: { web } }))
  return runner.startLabTarget({
    ...{ ...lab, environment: 'local-lab', repoDir },
    labConfig: {
      ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
      dockerComposeFile: 'compose.yml',
    },
  })
}
