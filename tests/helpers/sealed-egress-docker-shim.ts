/**
 * The engine behind the lab's `docker` CLI shim (`sealed-egress-lab.ts:dockerShim` puts a real `docker` executable on
 * `PATH` that asks it over a unix socket): answers the read-only engine commands from a topology, in the engine's own
 * output shapes, after applying the armed fault. Any command, flag, filter or template it does not model exits non-zero
 * with a message, so a test can never read an invented answer (a trial `run` / `create` is refused).
 */
import { LAB_PROXY_IMAGE_DEFAULT } from '../../src/server/lab-proxy.ts'
import { parseArgs } from 'node:util'
import { templateKey } from './go-json-template.ts'

export type ShimMount =
  | { readonly kind: 'volume'; readonly name: string; readonly target: string }
  | { readonly kind: 'bind'; readonly source: string; readonly target: string }

/**
 * `standing`: a service container of `compose up`. `one_off`: a transient `compose run` container; Compose labels it
 * `oneoff=True` and gives it no service alias, so nothing in the standing topology dials it by name. `plain`: a
 * `docker run` container with exactly these labels.
 */
export type ShimLifecycle =
  | { readonly kind: 'standing' }
  | { readonly kind: 'one_off'; readonly slug: string }
  | { readonly kind: 'plain'; readonly labels: Readonly<Record<string, string>> }

export interface ShimContainer {
  /** The full 64-hex engine id. */
  readonly id: string
  readonly name: string
  readonly image: string
  /** The compose project it is labelled with. */
  readonly project: string
  readonly service: string
  /**
   * `created` (not started yet) and `exited` are listed only by `ps --all` and publish nothing; `restarting` is listed
   * as running between two starts, publishing nothing and answering no name.
   */
  readonly state: 'running' | 'created' | 'exited' | 'restarting'
  /** Whether its processes are paused (`docker pause`; it is still `Running`, as Docker reports it). */
  readonly paused?: boolean
  readonly lifecycle: ShimLifecycle
  readonly env: readonly string[]
  /** Its command line (none configured when omitted). */
  readonly entrypoint?: readonly string[]
  readonly cmd?: readonly string[]
  readonly mounts: readonly ShimMount[]
  /** Its `--tmpfs` targets and options (none when omitted). */
  readonly tmpfs?: Readonly<Record<string, string>>
  /** Whether it runs `--read-only` (it does not when omitted). */
  readonly readonlyRootfs?: boolean
  /** `hostIp`: the host address it is published on (`127.0.0.1` when omitted); one entry per address. */
  readonly ports: readonly {
    readonly container: number
    readonly host: number
    readonly hostIp?: string
  }[]
  /** The one network it is on instead of the topology's (another project's own). */
  readonly ownNetwork?: string
  /** `HostConfig.NetworkMode` in place of the topology's: `container:<id>` runs it in the network of that container. */
  readonly networkMode?: string
  /** When its current start began; another value is another start. */
  readonly startedAt?: string
  /** What it exited with (0 when omitted). */
  readonly exitCode?: number
  /** How often its restart policy started it again (0 when omitted). */
  readonly restartCount?: number
}

/** The engine's containers, joined to `network` unless one names its `ownNetwork`; each of `moreNetworks` holds the containers it names by id. */
export interface ShimTopology {
  readonly network: string
  readonly moreNetworks: readonly { readonly name: string; readonly members: readonly string[] }[]
  readonly containers: readonly ShimContainer[]
}

/** The armed fault hits every call whose argv holds all of `argvHas`. `hang` never answers (the caller must kill it). */
export type ShimFault =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'exit'
      readonly argvHas: readonly string[]
      readonly code: number
      readonly stderr: string
    }
  | { readonly kind: 'hang'; readonly argvHas: readonly string[] }

export interface ShimState {
  readonly engine: { readonly host: string; readonly rootDir: string }
  readonly topology: ShimTopology
  readonly fault: ShimFault
  /** The containers a `pause` of a caller holds, by id. */
  readonly held: Set<string>
}

type Doc = Readonly<Record<string, unknown>>

class ShimExit extends Error {
  readonly code: number
  constructor(code: number, message: string) {
    super(message)
    this.code = code
  }
}

const unsupported = (what: string): never => {
  throw new ShimExit(125, `docker shim: unsupported ${what}`)
}

const labelsOf = (c: ShimContainer): Readonly<Record<string, string>> =>
  c.lifecycle.kind === 'plain'
    ? c.lifecycle.labels
    : {
        'com.docker.compose.project': c.project,
        'com.docker.compose.service': c.service,
        'com.docker.compose.container-number': '1',
        'com.docker.compose.oneoff': c.lifecycle.kind === 'one_off' ? 'True' : 'False',
        ...(c.lifecycle.kind === 'one_off' ? { 'com.docker.compose.slug': c.lifecycle.slug } : {}),
      }

const networkIdOf = (network: string): string =>
  Buffer.from(network).toString('hex').padEnd(64, '0').slice(0, 64)
const addressOf = (at: number): string => `172.28.0.${at + 2}`

/** Whether it runs in the network of another container: it is on no network, and its `ports` are that container's. */
const joinsContainer = (c: ShimContainer): boolean =>
  c.networkMode?.startsWith('container:') ?? false

function containerDoc(
  c: ShimContainer,
  at: number,
  { topology, held }: Pick<ShimState, 'topology' | 'held'>,
): Doc {
  const running = c.state === 'running'
  const restarting = c.state === 'restarting'
  const { network } = topology
  const aliases = c.lifecycle.kind === 'one_off' ? [c.name] : [c.name, c.service]
  const bindings = Object.fromEntries(
    c.ports.map(({ container }) => [
      `${container}/tcp`,
      c.ports
        .filter(p => p.container === container)
        .map(p => ({ HostIp: p.hostIp ?? '127.0.0.1', HostPort: String(p.host) })),
    ]),
  )
  const joined = joinsContainer(c)
    ? []
    : [
        c.ownNetwork ?? network,
        ...topology.moreNetworks.flatMap(n => (n.members.includes(c.id) ? [n.name] : [])),
      ]
  return {
    Id: c.id,
    Name: `/${c.name}`,
    Image: `sha256:${c.id}`,
    RestartCount: c.restartCount ?? 0,
    State: {
      ...{ Status: c.state, Running: running || restarting, Restarting: restarting },
      Paused: c.paused === true || held.has(c.id),
      ...{ ExitCode: c.exitCode ?? 0, Pid: 0, StartedAt: c.startedAt ?? '2026-01-01T00:00:00Z' },
      FinishedAt: running ? '0001-01-01T00:00:00Z' : '2026-01-01T00:00:05Z',
    },
    Config: {
      ...{ Image: c.image, Env: c.env, Labels: labelsOf(c), User: '1000:1000' },
      Hostname: c.id.slice(0, 12),
      ...{ Entrypoint: c.entrypoint ?? null, Cmd: c.cmd ?? null, WorkingDir: '/app' },
    },
    HostConfig: {
      NetworkMode: c.networkMode ?? network,
      AutoRemove: c.lifecycle.kind === 'one_off',
      PortBindings: joinsContainer(c) ? {} : bindings,
      IpcMode: 'private',
      Tmpfs: c.tmpfs ?? null,
      ReadonlyRootfs: c.readonlyRootfs ?? false,
    },
    Mounts: c.mounts.map(m =>
      m.kind === 'volume'
        ? { Type: 'volume', Name: m.name, Source: '', Destination: m.target, RW: true }
        : { Type: 'bind', Source: m.source, Destination: m.target, RW: true },
    ),
    NetworkSettings: {
      Ports: running ? bindings : {},
      Networks: Object.fromEntries(
        joined.map(name => [
          name,
          {
            NetworkID: networkIdOf(name),
            IPAddress: running ? addressOf(at) : '',
            Aliases: restarting ? null : aliases,
            DNSNames: restarting ? null : [...aliases, c.id.slice(0, 12)],
          },
        ]),
      ),
    },
  }
}

/** Network `ref` (a name or an id); only a running container is a member the engine lists. */
function networkDoc(ref: string, topology: ShimTopology): Doc | undefined {
  const { network, containers, moreNetworks } = topology
  const networks = [
    {
      name: network,
      members: containers.flatMap(c => (c.ownNetwork || joinsContainer(c) ? [] : [c.id])),
    },
    ...moreNetworks,
  ]
  const found = networks.find(({ name }) => ref === name || ref === networkIdOf(name))
  if (found === undefined) return undefined
  return {
    Name: found.name,
    Id: networkIdOf(found.name),
    Driver: 'bridge',
    Containers: Object.fromEntries(
      containers.flatMap((c, at) =>
        c.state === 'running' && found.members.includes(c.id)
          ? [[c.id, { Name: c.name, IPv4Address: `${addressOf(at)}/16`, IPv6Address: '' }]]
          : [],
      ),
    ),
  }
}

/** Render `--format`: only `{{json .A.B}}` and `{{.A.B}}` field paths, anywhere in the template. */
function render(template: string, doc: Doc): string {
  const out = template.replace(
    /\{\{(json )?\.([\w.]*)\}\}/g,
    (_all, json: string | undefined, path: string) => {
      let at: unknown = doc
      for (const field of path.split('.').filter(k => k !== '')) {
        const key = templateKey(at ?? {}, field)
        if (typeof at !== 'object' || at === null || !Object.hasOwn(at, key))
          unsupported(`template field .${path}`)
        at = (at as Doc)[key]
      }
      return json === undefined && typeof at !== 'object' ? String(at) : JSON.stringify(at)
    },
  )
  return template.replace(/\{\{(json )?\.[\w.]*\}\}/g, '').includes('{{')
    ? unsupported(`template ${template}`)
    : out
}

function parsed(args: readonly string[]) {
  try {
    return parseArgs({
      args: [...args],
      allowPositionals: true,
      options: {
        all: { type: 'boolean', short: 'a', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        'no-trunc': { type: 'boolean', default: false },
        filter: { type: 'string', multiple: true, default: [] },
        format: { type: 'string', short: 'f' },
        type: { type: 'string' },
      },
    })
  } catch (err) {
    return unsupported(`flags: ${err instanceof Error ? err.message : String(err)}`)
  }
}

function matchesFilter(c: ShimContainer, filter: string, { network }: ShimTopology) {
  const eq = filter.indexOf('=')
  const [key, value] = [filter.slice(0, eq), filter.slice(eq + 1)]
  switch (key) {
    case 'label':
      return Object.entries(labelsOf(c)).some(([k, v]) => value === k || value === `${k}=${v}`)
    case 'network':
      return [c.ownNetwork ?? network].some(on => value === on || value === networkIdOf(on))
    case 'publish':
      return c.ports.some(p => value === String(p.host) || value === `${p.host}/tcp`)
    case 'volume':
      return c.mounts.some(m => value === m.target || (m.kind === 'volume' && value === m.name))
    default:
      return unsupported(`filter ${filter}`)
  }
}

/** Print each found object's document; any missing one still fails the call after the found ones (as the engine does). */
function inspect(
  names: readonly string[],
  format: string | undefined,
  find: (name: string) => Doc | undefined,
  missing: (name: string) => string,
  print: (line: string) => void,
): void {
  if (names.length === 0) unsupported('inspect without an object')
  const found = names.map(find).filter(doc => doc !== undefined)
  if (format === undefined) print(JSON.stringify(found, null, 4))
  else for (const doc of found) print(render(format, doc))
  const absent = names.filter(name => find(name) === undefined)
  if (absent.length > 0) throw new ShimExit(1, absent.map(missing).join('\n'))
}

function answer(argv: readonly string[], state: ShimState, print: (line: string) => void): void {
  const { engine, topology } = state
  const [verb = '', ...rest] = argv[0] === 'container' ? argv.slice(1) : argv
  const { containers } = topology
  switch (verb) {
    case 'info':
    case 'version': {
      const doc =
        verb === 'info'
          ? {
              Name: engine.host,
              DockerRootDir: engine.rootDir,
              OperatingSystem: 'Linux',
              OSType: 'linux',
              ServerVersion: '29.0.0',
              Containers: containers.length,
              ContainersRunning: containers.length,
            }
          : {
              Client: { Version: '29.0.0' },
              Server: { Version: '29.0.0', Platform: { Name: 'Docker Engine - Community' } },
            }
      print(render(parsed(rest).values.format ?? '{{json .}}', doc))
      return
    }
    case 'ps':
    case 'ls': {
      const { values } = parsed(rest)
      if (!values.quiet || values.format !== undefined) unsupported('ps without --quiet')
      for (const c of containers)
        if (
          (values.all || c.state === 'running' || c.state === 'restarting') &&
          values.filter.every(filter => matchesFilter(c, filter, topology))
        )
          print(values['no-trunc'] ? c.id : c.id.slice(0, 12))
      return
    }
    case 'inspect': {
      const { values, positionals } = parsed(rest)
      if (values.type !== undefined && values.type !== 'container')
        unsupported(`inspect --type ${values.type}`)
      const find = (ref: string): Doc | undefined => {
        const at = containers.findIndex(
          c => c.name === ref || (ref.length >= 12 && c.id.startsWith(ref)),
        )
        const c = containers[at]
        return c === undefined ? undefined : containerDoc(c, at, state)
      }
      const missing = (ref: string) => `Error response from daemon: No such container: ${ref}`
      inspect(positionals, values.format, find, missing, print)
      return
    }
    case 'pause':
    case 'unpause': {
      for (const id of rest) verb === 'pause' ? state.held.add(id) : state.held.delete(id)
      return
    }
    // The lab's helper image, and no other, is on the engine.
    case 'image': {
      const [sub, ...args] = rest
      const { values, positionals } = parsed(args)
      if (sub !== 'inspect' || positionals.some(ref => ref !== LAB_PROXY_IMAGE_DEFAULT))
        unsupported(`command ${argv.join(' ')}`)
      const find = (): Doc => ({ Id: `sha256:${'e'.repeat(64)}` })
      inspect(positionals, values.format, find, ref => `No such image: ${ref}`, print)
      return
    }
    // No container of it ever wrote to its rootfs.
    case 'diff':
      return
    case 'network':
    case 'volume': {
      const [sub, ...args] = rest
      if (sub !== 'inspect') unsupported(`command ${argv.join(' ')}`)
      const { values, positionals } = parsed(args)
      const volumes = new Set(
        containers.flatMap(c => c.mounts.flatMap(m => (m.kind === 'volume' ? [m.name] : []))),
      )
      const find = (name: string): Doc | undefined => {
        if (verb === 'network') return networkDoc(name, topology)
        const Mountpoint = `/var/lib/docker/volumes/${name}/_data`
        const doc = { Name: name, Driver: 'local', Mountpoint, Options: null, Scope: 'local' }
        return volumes.has(name) ? doc : undefined
      }
      const missing = (name: string) =>
        verb === 'network'
          ? `Error response from daemon: network ${name} not found`
          : `Error response from daemon: get ${name}: no such volume`
      inspect(positionals, values.format, find, missing, print)
      return
    }
    default:
      unsupported(`command ${argv.join(' ')}`)
  }
}

/** What one `docker <argv>` call prints and exits with (`null`: the armed fault never answers it). */
export function shimAnswer(
  argv: readonly string[],
  state: ShimState,
): { readonly code: number; readonly stdout: string; readonly stderr: string } | null {
  const { fault } = state
  let stdout = ''
  try {
    if (fault.kind !== 'none' && fault.argvHas.every(word => argv.includes(word))) {
      if (fault.kind === 'hang') return null
      throw new ShimExit(fault.code, fault.stderr)
    }
    answer(argv, state, line => void (stdout += `${line}\n`))
    return { code: 0, stdout, stderr: '' }
  } catch (err) {
    if (!(err instanceof ShimExit)) throw err
    return { code: err.code, stdout, stderr: `${err.message}\n` }
  }
}
