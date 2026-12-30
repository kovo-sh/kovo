/**
 * The container engine boundary as a PostgreSQL fork's isolation sees it (test helper, no Docker): every live
 * PostgreSQL server (and any front of it, e.g. a booted lab's `kovo-db-tap`) on the live network answers `inspect` with
 * its engine facts, `SHOW port` / `data_directory` / `unix_socket_directories` / `hba_file` and its `pg_authid` read
 * privilege through its client, and its `pg_hba.conf` through `cat`; `volume inspect` answers a plain local volume
 * (or a test's `volumes` doc); `stat`,
 * `pg_dumpall`, the `S_0` init container, volume / network creation, the cloned servers, their readiness probes, a
 * fork bridge's own `kovo-net-sinkhole`, `network connect` and `network disconnect` all
 * succeed and are recorded. A fork app run or created on a fork bridge
 * answers its endpoint inspect at the next bridge IPv4. `network inspect` of the live network lists, by engine id, every
 * server the fork inspected (the discovered universe), every front and every extra `peers` member (a compose sibling, a
 * run infra container with its labels) and every `uninspectable` member (listed, but its `inspect` answers nothing).
 * `info` names this host (a local engine) unless `engineHost` says otherwise. `ps --all --quiet --no-trunc` lists every
 * server, front, peer, `others` (running on no live network) and `stopped` container, and
 * `inspect --type container <ids...>` answers them as one array.
 *
 * The live app `primary`, when named, runs on the live network and answers its own `inspect` with the mounts its launch
 * argv holds (read on every call: a getter recreates it mid-run).
 *
 * `answer(argv)` returns the engine's stdout for those argvs and `undefined` for anything else, so a test's own
 * scripted docker / exec answers the rest.
 */
import { createHash } from 'node:crypto'
import { hostname, tmpdir } from 'node:os'
import { readableMountsOfArgs } from '../../src/server/runtime/lab/lab-fork-mount-argv.ts'
import { isFullContainerId } from '../../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { rowLines } from './db-row-stream.ts'

export interface PgForkEngineHost {
  readonly container: string
  readonly aliases: readonly string[]
  /** Engine-reported mounts (`Type` / `Name` / `Source` / `Destination` / `RW`). */
  readonly mounts?: readonly Record<string, unknown>[]
  /** Engine-reported `Config.Labels`. */
  readonly labels?: Readonly<Record<string, string>>
}

/** The live app primary a fork clones, by its launch's mount argv. */
export interface PgForkEnginePrimary {
  readonly name: string
  readonly id: string
  readonly mountArgs: readonly string[]
}

/** The engine id of the live network `network`, by which a closed stack names it. */
export const networkIdOf = (network: string): string => `net-${network}`

const RUNNING = {
  ...{ Status: 'running', Running: true, Paused: false, Restarting: false },
  ...{ StartedAt: '2026-12-01T00:00:00Z', FinishedAt: '0001-01-01T00:00:00Z' },
}
const STOPPED = {
  ...{ ...RUNNING, Status: 'exited', Running: false },
  FinishedAt: '2026-12-01T00:00:05Z',
}

const primaryDoc = (
  { id, name, mountArgs }: PgForkEnginePrimary,
  network: string,
): Record<string, unknown> => ({
  Id: id,
  Name: `/${name}`,
  State: RUNNING,
  Config: { Hostname: id.slice(0, 12), Labels: {} },
  HostConfig: { NetworkMode: network },
  NetworkSettings: { Networks: { [network]: { NetworkID: networkIdOf(network), Aliases: [] } } },
  Mounts: readableMountsOfArgs(mountArgs).map(m => ({
    ...(m.kind === 'volume'
      ? { Type: 'volume', Name: m.name }
      : { Type: 'bind', Source: m.source }),
    ...{ Destination: m.target, RW: !m.readOnly },
  })),
})

/** The full engine id of the scripted container `container`, which a test may already name it by. */
export const idOf = (container: string): string =>
  isFullContainerId(container) ? container : createHash('sha256').update(container).digest('hex')

export interface PgForkEngine {
  answer(argv: readonly string[]): string | undefined
  /** Every `pg_dumpall` exec argv. */
  readonly dumps: string[][]
  /** Every `S_0` restore init container `run` argv. */
  readonly s0Inits: string[][]
  /** Every cloned server `run` argv. */
  readonly clones: string[][]
  /** Every fork bridge sinkhole `run` argv. */
  readonly sinkholes: string[][]
  /** Every fork app `run` argv on a fork bridge. */
  readonly forkApps: string[][]
  /** Every `network connect` argv. */
  readonly connects: string[][]
  /** Every `network disconnect` argv. */
  readonly disconnects: string[][]
  /** Fork bridges / volumes the engine created, and those removed since. */
  readonly networks: string[]
  readonly volumes: string[]
  readonly removedNetworks: string[]
  readonly removedVolumes: string[]
}

/** The official image's `pg_hba.conf`: local + loopback `trust`, every other host client `scram-sha-256`. */
export const PG_FORK_ENGINE_HBA = [
  'local all all trust',
  'host all all 127.0.0.1/32 trust',
  'host all all ::1/128 trust',
  'host all all all scram-sha-256',
  '',
].join('\n')
/** A `pg_dumpall` of a cluster bootstrapped as `postgres` (every role created, then altered; one database). */
export const PG_FORK_ENGINE_DUMP = [
  '-- PostgreSQL database cluster dump',
  'CREATE ROLE app;',
  'ALTER ROLE app WITH NOSUPERUSER INHERIT NOCREATEROLE NOCREATEDB LOGIN;',
  'CREATE ROLE postgres;',
  'ALTER ROLE postgres WITH SUPERUSER INHERIT CREATEROLE CREATEDB LOGIN REPLICATION BYPASSRLS;',
  '\\connect app',
  'CREATE ROLE postgres;',
  '',
].join('\n')
export const PG_FORK_ENGINE_HBA_FILE = '/var/lib/postgresql/data/pg_hba.conf'

export const PG_FORK_ENGINE_IMAGE = `sha256:${'9'.repeat(64)}`
export const PG_FORK_ENGINE_DATA_DIR = '/var/lib/postgresql/data'
export const PG_FORK_ENGINE_CONFIG_FILE = `${PG_FORK_ENGINE_DATA_DIR}/postgresql.conf`
export const PG_FORK_ENGINE_AUTO_CONF = `${PG_FORK_ENGINE_DATA_DIR}/postgresql.auto.conf`
export const PG_FORK_ENGINE_SOCKET_DIR = '/var/run/postgresql'

const nameOf = (argv: readonly string[]): string => argv[argv.indexOf('--name') + 1] ?? ''

export function pgForkEngine(input: {
  readonly network: string
  readonly servers: readonly PgForkEngineHost[]
  readonly fronts?: readonly PgForkEngineHost[]
  readonly primary?: PgForkEnginePrimary
  /** Other live-network members (neither a server nor a front of one). */
  readonly peers?: readonly PgForkEngineHost[]
  /** Live-network members the engine lists but cannot inspect. */
  readonly uninspectable?: readonly string[]
  /** Other running containers on no live network (`network_mode: none`, another stack): `docker ps` lists them. */
  readonly others?: readonly PgForkEngineHost[]
  /** Stopped containers, read on every call (a test may add one mid-run): only `docker ps --all` lists them. */
  readonly stopped?: readonly PgForkEngineHost[]
  readonly port?: number
  /** The server's major version (default 16): one below 13 has no `log_parameter_max_length*` and refuses to start on it. */
  readonly major?: number
  /** The host name `info` reports (default: this host, so the engine is attested local). */
  readonly engineHost?: string
  /** The live identity's `pg_authid` read privilege (default `t`: a superuser). */
  readonly authid?: 't' | 'f'
  /** The live identity's `pg_file_settings` read privilege (default: `authid`'s, as a superuser holds both). */
  readonly fileSettingsReadable?: 't' | 'f'
  /** What `pg_settings` answers of the config files and what beats them (`n`, `v`, `s` source, `f` source file). */
  readonly runningSettings?: readonly Readonly<Record<'n' | 'v' | 's' | 'f', string | null>>[]
  /** Config files by path (default: an empty `postgresql.conf` and `postgresql.auto.conf` in the data directory). */
  readonly configFiles?: Readonly<Record<string, string>>
  readonly hba?: string
  /** The live config files' settings (`pg_file_settings`, every include resolved), in file order, none in `pg_settings` (default: none). */
  readonly fileSettings?: readonly (readonly [string, string])[]
  /** `volume inspect` docs by volume name (default: a plain local volume under `/var/lib/docker/volumes`). */
  readonly volumes?: Readonly<Record<string, Record<string, unknown>>>
}): PgForkEngine {
  /** Read on every call, as `stopped` is. */
  const hosts = () => [
    ...input.servers,
    ...(input.fronts ?? []),
    ...(input.peers ?? []),
    ...(input.others ?? []),
  ]
  const engine: PgForkEngine = {
    answer,
    dumps: [],
    s0Inits: [],
    clones: [],
    sinkholes: [],
    forkApps: [],
    connects: [],
    disconnects: [],
    networks: [],
    volumes: [],
    removedNetworks: [],
    removedVolumes: [],
  }
  const configFiles: Readonly<Record<string, string>> = input.configFiles ?? {
    [PG_FORK_ENGINE_CONFIG_FILE]: '',
    [PG_FORK_ENGINE_AUTO_CONF]: '',
  }
  const hasParameterSettings = (input.major ?? 16) >= 13
  const appIps = new Map<string, { network: string; ip: string }>()
  const inspected = new Set<string>()
  function docOf(host: PgForkEngineHost): Record<string, unknown> {
    const undiscovered = input.servers.includes(host) && !inspected.has(host.container)
    const onLive =
      !undiscovered && ![...(input.others ?? []), ...(input.stopped ?? [])].includes(host)
    return {
      Id: idOf(host.container),
      Name: `/${host.container}`,
      Image: PG_FORK_ENGINE_IMAGE,
      State: (input.stopped ?? []).includes(host) ? STOPPED : RUNNING,
      Config: { Hostname: idOf(host.container).slice(0, 12), Labels: host.labels ?? {} },
      HostConfig: { NetworkMode: onLive ? input.network : 'none' },
      Mounts: (
        host.mounts ?? [
          { Type: 'volume', Name: `${host.container}-data`, Destination: PG_FORK_ENGINE_DATA_DIR },
        ]
      ).map(mount => ({ RW: true, ...mount })),
      NetworkSettings: {
        Networks: onLive
          ? {
              [input.network]: {
                NetworkID: networkIdOf(input.network),
                Aliases: host.aliases,
                DNSNames: host.aliases,
              },
            }
          : {},
      },
    }
  }
  function answer(argv: readonly string[]): string | undefined {
    const [verb, sub] = argv
    const target = argv.at(-1) ?? ''
    if (verb === 'network' && sub === 'inspect' && target === input.network)
      return JSON.stringify(
        Object.fromEntries(
          [
            ...input.servers.filter(h => inspected.has(h.container)),
            ...(input.fronts ?? []),
            ...(input.peers ?? []),
            ...(input.uninspectable ?? []).map(container => ({ container })),
          ].map(h => [idOf(h.container), { Name: h.container }]),
        ),
      )
    if (verb === 'inspect' && argv[4] === '{{json .}}') {
      if (input.primary?.id === target)
        return JSON.stringify(primaryDoc(input.primary, input.network))
      const host = hosts().find(h => h.container === target || idOf(h.container) === target)
      if (host === undefined) return undefined
      // A batch inspect of every running container is a listing, not the fork's discovery of this server.
      if (argv.length === 6) inspected.add(host.container)
      return JSON.stringify(docOf(host))
    }
    if (verb === 'info')
      return JSON.stringify({ Name: input.engineHost ?? hostname(), DockerRootDir: tmpdir() })
    // Every running container (each listed by full id); `inspect --type container` answers them as one array.
    if (verb === 'ps' && argv.includes('--quiet') && argv.includes('--no-trunc'))
      return [
        ...(input.primary === undefined ? [] : [input.primary.id]),
        ...[...hosts(), ...(argv.includes('--all') ? (input.stopped ?? []) : [])].map(h =>
          idOf(h.container),
        ),
        ...(input.uninspectable ?? []).map(idOf),
      ]
        .map(id => `${id}\n`)
        .join('')
    if (verb === 'inspect' && sub === '--type' && !argv.includes('--format')) {
      const known = [...hosts(), ...(input.stopped ?? [])]
      const docs = argv.slice(3).map(id => {
        if (input.primary?.id === id) return primaryDoc(input.primary, input.network)
        const host = known.find(h => idOf(h.container) === id)
        return host === undefined ? undefined : docOf(host)
      })
      return docs.every(doc => doc !== undefined) ? JSON.stringify(docs) : undefined
    }
    if (argv.includes('--command=SHOW port')) return `${input.port ?? 5432}\n`
    if (argv.includes('--command=SHOW data_directory')) return `${PG_FORK_ENGINE_DATA_DIR}\n`
    if (argv.includes('--command=SHOW unix_socket_directories'))
      return `${PG_FORK_ENGINE_SOCKET_DIR}\n`
    if (argv.includes('--command=SHOW hba_file')) return `${PG_FORK_ENGINE_HBA_FILE}\n`
    if (argv.includes('--command=SELECT rolname FROM pg_roles WHERE oid = 10')) return 'postgres\n'
    if (argv.some(a => a.startsWith('--command=SELECT encode(convert_to(r.rolname')))
      return `${Buffer.from('postgres').toString('hex')}\n`
    if (argv.includes('--command=SHOW config_file')) return `${PG_FORK_ENGINE_CONFIG_FILE}\n`
    if (argv.some(a => a.startsWith("--command=SELECT has_table_privilege('pg_catalog.pg_file_")))
      return `${input.fileSettingsReadable ?? input.authid ?? 't'}\n`
    if (
      argv.some(a =>
        a.startsWith('--command=SELECT name FROM pg_catalog.pg_settings WHERE name IN'),
      )
    )
      return hasParameterSettings
        ? 'log_parameter_max_length\nlog_parameter_max_length_on_error\n'
        : '\n'
    if (argv.some(a => a.startsWith('--command=') && a.includes('FROM pg_catalog.pg_settings')))
      return rowLines((input.runningSettings ?? []).map(({ n, v, s, f }) => ({ n, v, s, f })))
    if (verb === 'exec' && argv.includes('cat') && Object.hasOwn(configFiles, target))
      return configFiles[target]
    if (argv.some(a => a.startsWith('--command=SELECT has_table_privilege(')))
      return `${input.authid ?? 't'}\n`
    if (
      argv.some(a => a.startsWith('--command=') && a.includes('FROM pg_catalog.pg_file_settings'))
    )
      return rowLines((input.fileSettings ?? []).map(([n, f]) => ({ n, f, v: null, s: null })))
    if (verb === 'exec' && argv.includes('cat') && target === PG_FORK_ENGINE_HBA_FILE)
      return input.hba ?? PG_FORK_ENGINE_HBA
    if (verb === 'exec' && target === '/proc/1/cmdline') return 'postgres\u0000'
    if (verb === 'volume' && sub === 'inspect') {
      const doc = input.volumes?.[target] ?? {
        Name: target,
        Driver: 'local',
        Mountpoint: `/var/lib/docker/volumes/${target}/_data`,
        Options: null,
      }
      return `${JSON.stringify(doc)}\n`
    }
    if (verb === 'exec' && argv.includes('stat') && argv.includes('%u:%g')) return '999:999\n'
    if (verb === 'exec' && argv.includes('pg_dumpall')) {
      engine.dumps.push([...argv])
      return PG_FORK_ENGINE_DUMP
    }
    if (verb === 'volume' && sub === 'create') {
      engine.volumes.push(target)
      return `${target}\n`
    }
    if (verb === 'volume' && sub === 'rm' && engine.volumes.includes(target)) {
      engine.removedVolumes.push(target)
      return ''
    }
    if (verb === 'network' && sub === 'create') {
      engine.networks.push(target)
      return `${target}-id\n`
    }
    if (verb === 'network' && sub === 'rm' && engine.networks.includes(target)) {
      engine.removedNetworks.push(target)
      return ''
    }
    if (verb === 'network' && sub === 'connect') {
      engine.connects.push([...argv])
      return ''
    }
    if (verb === 'network' && sub === 'disconnect') {
      engine.disconnects.push([...argv])
      return ''
    }
    if (verb === 'run' || verb === 'create') {
      const name = nameOf(argv)
      if (!hasParameterSettings && argv.some(a => a.includes('log_parameter_max_length')))
        throw new Error('FATAL: unrecognized configuration parameter "log_parameter_max_length"')
      const recorded: readonly (readonly [string, string[][]])[] = [
        ['kovo-lab-pgs0init-', engine.s0Inits],
        ['kovo-lab-forkpg-', engine.clones],
        ['kovo-lab-sinkhole-', engine.sinkholes],
      ]
      for (const [prefix, list] of recorded)
        if (name.startsWith(prefix)) {
          list.push([...argv])
          return ''
        }
      if (name.startsWith('kovo-lab-volclone-'))
        return engine.volumes.some(v => argv.some(a => a.includes(`source=${v},`))) ? '' : undefined
      const network = argv[argv.indexOf('--network') + 1] ?? ''
      if (engine.networks.includes(network)) {
        engine.forkApps.push([...argv])
        appIps.set(name, { network, ip: `10.89.0.${10 + appIps.size}` })
        return `${name}-id\n`
      }
      return undefined
    }
    if (verb === 'exec' && (argv[1] ?? '').startsWith('kovo-lab-forkpg-')) return ''
    if (verb === 'inspect' && argv[4] === '{{json .NetworkSettings.Networks}}') {
      const app = appIps.get(target)
      if (app === undefined) return undefined
      return JSON.stringify({
        [app.network]: { NetworkID: `${app.network}-id`, IPAddress: app.ip },
      })
    }
    return undefined
  }
  return engine
}

/** The argv's values of every `flag` occurrence. */
export function flagValues(argv: readonly string[], flag: string): string[] {
  return argv.flatMap((a, at) => (argv[at - 1] === flag ? [a] : []))
}
