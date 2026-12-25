/**
 * A stateful fake container engine for a full `LabRunner.startLabTarget` boot: it answers `ps` / `inspect` from the
 * containers the runner's own `docker run` argvs launched (their labels, env and image), so whatever reads the engine
 * afterwards sees the lab Kovo planned. The lab proxy it starts is a real unix-socket HTTP server answering 200.
 */
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import { join } from 'node:path'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'

interface Launched {
  readonly id: string
  readonly name: string
  readonly labels: Readonly<Record<string, string>>
  readonly env: readonly string[]
  /** `null` while it runs. */
  exitCode: number | null
  /** What `inspect .Mounts` lists: nothing until a test adds one (an image `VOLUME` no launch argv shows). */
  readonly mounts: { readonly Destination: string; readonly RW: boolean }[]
  /** What `inspect .HostConfig` says of its rootfs: as launched, until a test changes it. */
  readonlyRootfs: boolean
  /** The `--tmpfs` specs it was launched with. */
  readonly tmpfs: readonly string[]
  /** What `exec <ctr> find` lists, each path only when a root it was given holds it: nothing until a test adds one. */
  readonly files: string[]
}

export interface BootedLabEngine {
  readonly docker: DockerRunner
  /** The launched container of compose / lab service `service`. */
  containerOf(service: string): Launched
  /** What the target answers through the lab proxy (200 until a test changes it). */
  status: number
}

const flagValues = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((arg, i) => (argv[i - 1] === flag ? [arg] : []))

const PROXY_SOURCE = 'type=bind,source='

const documentOf = (c: Launched): Record<string, unknown> => ({
  Id: c.id,
  Name: `/${c.name}`,
  RestartCount: 0,
  State: {
    Status: c.exitCode === null ? 'running' : 'exited',
    Running: c.exitCode === null,
    Restarting: false,
    ExitCode: c.exitCode ?? 0,
    StartedAt: '2026-01-01T00:00:00Z',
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
  NetworkSettings: { Networks: {} },
})

export function bootedLabEngine(t: { after(fn: () => Promise<void>): void }): BootedLabEngine {
  const containers = new Map<string, Launched>()
  const proxies: Server[] = []
  let launches = 0
  t.after(async () => {
    for (const server of proxies) {
      server.closeAllConnections()
      await new Promise<void>(done => server.close(() => done()))
    }
  })

  const launch = async (argv: readonly string[]): Promise<string> => {
    const name = flagValues(argv, '--name')[0] ?? ''
    const id = (++launches).toString(16).padStart(64, '0')
    const labels = Object.fromEntries(
      flagValues(argv, '--label').map(l => [
        l.slice(0, l.indexOf('=')),
        l.slice(l.indexOf('=') + 1),
      ]),
    )
    containers.set(name, {
      id,
      name,
      labels,
      env: flagValues(argv, '-e'),
      exitCode: null,
      mounts: [],
      readonlyRootfs: argv.includes('--read-only'),
      tmpfs: flagValues(argv, '--tmpfs'),
      files: [],
    })
    if (labels['dev.kovo.role'] === 'proxy') {
      const mount = argv.find(arg => arg.startsWith(PROXY_SOURCE)) ?? ''
      const dir = mount.slice(PROXY_SOURCE.length, mount.indexOf(',target='))
      for (const file of ['proxy.sock', 'fork.sock']) {
        const server = createServer((_req, res) => res.writeHead(engine.status).end('ok'))
        await new Promise<void>(up => server.listen(join(dir, file), up))
        proxies.push(server)
      }
    }
    return id
  }

  const inspect = (argv: readonly string[]): string => {
    const ref = argv.at(-1) ?? ''
    const found = [...containers.values()].find(c => c.name === ref || c.id === ref)
    if (found === undefined) throw new Error(`Error: No such container: ${ref}`)
    if (argv.some(arg => arg.includes('.IPAddress'))) return '10.88.0.5'
    const doc = documentOf(found)
    const at = (path: string): unknown =>
      path
        .split('.')
        .filter(key => key !== '')
        .reduce<unknown>((value, key) => (value as Record<string, unknown>)[key], doc)
    const format = argv.find(arg => arg.includes('{{')) ?? '{{json .}}'
    return format.replace(
      /\{\{(json )?\.([\w.]*)\}\}/g,
      (_all, json: string | undefined, path: string) =>
        json === undefined ? String(at(path)) : JSON.stringify(at(path)),
    )
  }

  const docker: DockerRunner = async args => {
    const [verb] = args
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n'
    if (verb === 'run') return launch(args)
    if (verb === 'ps') {
      const labels = flagValues(args, '--filter').map(f => f.slice('label='.length))
      const all = args.some(arg => arg === '--all' || arg === '-a' || arg === '-aq')
      return [...containers.values()]
        .filter(c => all || c.exitCode === null)
        .filter(c =>
          labels.every(l => Object.entries(c.labels).some(([k, v]) => l === `${k}=${v}`)),
        )
        .map(c => c.id)
        .join('\n')
    }
    if (verb === 'inspect') return inspect(args)
    if (verb === 'exec' && args[2] === 'find') {
      const roots = args.slice(3, args.indexOf('-xdev'))
      const { files = [] } =
        [...containers.values()].find(c => c.id.startsWith(args[1] ?? '')) ?? {}
      return files.filter(f => roots.some(root => f.startsWith(`${root}/`))).join('\n')
    }
    if (verb === 'container' && args[1] === 'rm') for (const name of args) containers.delete(name)
    return ''
  }

  const engine: BootedLabEngine = {
    status: 200,
    docker,
    containerOf: service => {
      const found = [...containers.values()].find(
        c => c.labels['dev.kovo.service'] === service && c.labels['dev.kovo.role'] === undefined,
      )
      if (found === undefined) throw new Error(`the lab launched no service ${service}`)
      return found
    },
  }
  return engine
}
