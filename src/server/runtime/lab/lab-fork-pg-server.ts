/**
 * Per-fork cloned PostgreSQL servers on per-fork `--internal` networks (`layer: runtime`, shared by
 * `lab-fork-router.ts` and `lab-attach-fork.ts` through `lab-fork-pg-route.ts`). A fork never shares a network, a
 * server, a role or a socket with a live PostgreSQL server: it runs on its own bridge, where its own server answers
 * every name the live one answers, so no DNS spelling, IP format, config file or `ALTER ROLE` can reach the live one.
 *
 *   - {@link inspectPgServerSpec}: the live server as the engine and the server attest it: image, `SHOW port`,
 *     `SHOW data_directory` (owner `uid:gid`, never root), `SHOW unix_socket_directories`, its mounts, and every DNS
 *     name it (and each host-known front of it, a booted lab's `kovo-db-tap`) answers on the live network.
 *   - {@link freezePgServerS0}: once per live server per run, `pg_dumpall` (roles, every sibling database) restored
 *     into a labelled `S_0` data volume by a `--rm --network none` init container on the server's own image, which
 *     then installs the live `pg_hba.conf` (`lab-fork-pg-hba.ts`): the clone admits exactly whom the live server
 *     admits. Role password hashes ride the dump when the live identity reads `pg_authid`; otherwise each attested
 *     identity's own password is set on its role (every other role keeps none, so no password method admits it).
 *     The clone's `initdb` runs as the live bootstrap role (its grants restore as live), local `trust` only offline.
 *   - {@link startForkPgIsolation}: a fresh `kovo-lab-forknet-<hex>` `--internal` bridge (`inhibit_ipv4`: no gateway
 *     address, so no host service answers on it) and, per server, a volume
 *     clone of `S_0` served by a hardened container ONLY on that bridge (non-root, `--cap-drop ALL`,
 *     `no-new-privileges`, `--read-only`) answering every attested live name with `--network-alias`; a booted lab's
 *     fork gets its own `kovo-net-sinkhole` there, and every attested bridgeable live peer (never a live server or a
 *     front of one) is dual-homed onto it under its live names (`lab-fork-pg-bridge.ts`).
 *   - {@link startForkIngressRelay}: ONE hardened `role=relay` TCP forwarder on the live network (optionally publishing a
 *     loopback port), listening only on the addresses it held BEFORE it joins the fork bridge, dialing only the fork
 *     app's attested address there: ingress is one-way (zero listeners on the fork bridge, zero egress to the live one).
 *   - Every container and volume is named in the run's write-ahead record before it is created; the bridge carries the
 *     run's `dev.kovo.lab` / `dev.kovo.run` labels from its atomic creation (`ContainerSupervisor.recover` reaps it by
 *     label). {@link stopForkPgIsolation} reaps every resource the ledger holds, whatever step failed.
 *   - A fork whose primary shares a socket dir or mount source with a live server is refused by the caller
 *     (`lab-fork-pg-mounts.ts`).
 */
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER, LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import { sqlRunner } from './db-plant.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { authEnv } from './db-plant-read-session.ts'
import {
  connectForkBridgePeers,
  disconnectForkBridgePeer,
  startForkSinkhole,
} from './lab-fork-pg-bridge.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { assertNetworkIndependentHba } from './lab-fork-pg-hba.ts'
import { forgetAttachForkArtifact, writeAheadAttachFork } from './lab-attach-fork-launch.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { shortId } from './lab-db-anchor.ts'
import {
  copyIntoLabVolumeClone,
  createLabVolumeClone,
  labVolumeCloneLabels,
} from './lab-fork-volume-clone.ts'
import {
  createLabNetworkOnSubnetSlot,
  labOwnerLabelArgs,
  releaseLabNetworkSubnet,
} from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
import {
  LAB_LABELS,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { isPlainHostAlias, isRfc1918Ipv4 } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A live PostgreSQL connection (the server's admitted client identity). */
export type PgLiveConnection = Extract<
  DbConnection,
  { engine: 'postgres' | 'mysql' | 'mariadb' }
> & {
  readonly engine: 'postgres'
}

/** What the cloned-server choreography needs from the run's supervisor: its write-ahead ledger, labels and reaper. */
export type PgForkSupervisor = Pick<
  ContainerSupervisor,
  'stateDir' | 'ownerPid' | 'ownerExtraLabels' | 'removeContainerOutcome'
>

/** The engine and run handles every step runs through. */
export interface PgForkIo {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  readonly supervisor: PgForkSupervisor
}

/** One live PostgreSQL server as the engine and the server itself attest it. */
export interface PgServerSpec {
  readonly live: PgLiveConnection
  /** The live container's image id: the clone runs the same server binary and extensions. */
  readonly image: string
  readonly port: number
  /** The data directory owner's numeric `uid:gid` (never root): the clone runs as it. */
  readonly user: string
  readonly dataDirectory: string
  /** The live mount target covering the data directory (the data directory itself when none does). */
  readonly dataMount: string
  /** Absolute `unix_socket_directories` entries. */
  readonly socketDirs: readonly string[]
  readonly mounts: readonly AttachMount[]
  /** Every DNS name the server and its fronts answer on the live network (sorted, plain host aliases). */
  readonly aliases: readonly string[]
  /** The live bootstrap superuser's name (`pg_roles` oid 10): the clone's own bootstrap role, as on the live server. */
  readonly bootstrapRole: string
  /** Where the clone's role passwords come from (the live identity's `pg_authid` read privilege decides). */
  readonly rolePasswords: PgRolePasswords
  /** The live `pg_hba.conf` (`SHOW hba_file`), verbatim and network-independent: the clone installs it. */
  readonly hba: string
}

/** The dump's own role password hashes (the live identity reads `pg_authid`), or each attested identity's password. */
type PgRolePasswords = { readonly kind: 'dumped_hashes' } | { readonly kind: 'attested_identities' }

/** A live server's frozen `S_0` data volume. */
export interface PgServerS0 {
  readonly spec: PgServerSpec
  readonly volume: string
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (raw: unknown): string[] =>
  Array.isArray(raw) ? raw.filter((s): s is string => typeof s === 'string' && s !== '') : []
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

const hex = (): string => randomBytes(6).toString('hex')

/** Absolute, normalized and safe inside one `--mount` / `--tmpfs` / `--env` value. */
function assertPlainPath(path: string, what: string): string {
  const plain =
    posix.isAbsolute(path) &&
    posix.normalize(path) === path &&
    ![',', '"', ':', '\n', '\r', '\u0000'].some(ch => path.includes(ch))
  if (!plain) throw new Error(`lab fork pg: ${what} ${JSON.stringify(path)} is not a plain path`)
  return path
}

async function runAdmitted(
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

async function inspectDoc(
  exec: DbPlantExecutor,
  container: string,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const raw = await runAdmitted(exec, ['inspect', '--format', '{{json .}}', container], signal)
  return asRecord(JSON.parse(raw.trim()) as unknown)
}

/** The ONE endpoint on `networkName` (by name or id) of a networks map; anything else throws. */
function endpointOn(networks: unknown, networkName: string, who: string): Record<string, unknown> {
  const matches = Object.entries(asRecord(networks))
    .filter(([key, ep]) => key === networkName || asRecord(ep).NetworkID === networkName)
    .map(([, ep]) => asRecord(ep))
  const [ep] = matches
  if (matches.length !== 1 || ep === undefined)
    throw new Error(`lab fork pg: ${who} has ${matches.length} endpoints on ${networkName}`)
  return ep
}

/** Every DNS name the engine answers for an inspected container on `networkName` (plain aliases, else throws). */
function attestedNames(doc: Record<string, unknown>, networkName: string, who: string): string[] {
  const id = asString(doc.Id)
  const name = asString(doc.Name)
  if (id.length < 12 || name === '')
    throw new Error(`lab fork pg: ${who} has no container id / name`)
  const ep = endpointOn(asRecord(doc.NetworkSettings).Networks, networkName, who)
  const names = [
    ...asStrings(ep.Aliases),
    ...asStrings(ep.DNSNames),
    name.startsWith('/') ? name.slice(1) : name,
    shortId(id),
  ]
  const unplain = names.filter(alias => !isPlainHostAlias(alias))
  if (unplain.length > 0)
    throw new Error(`lab fork pg: ${who} answers names ${unplain.join(', ')} no fork can alias`)
  return names
}

function mountsOf(doc: Record<string, unknown>): AttachMount[] {
  const mounts: AttachMount[] = []
  for (const raw of Array.isArray(doc.Mounts) ? doc.Mounts : []) {
    const m = asRecord(raw)
    const target = asString(m.Destination)
    const readOnly = m.RW === false
    if (m.Type === 'volume')
      mounts.push({ kind: 'volume', name: asString(m.Name), target, readOnly })
    else if (m.Type === 'bind')
      mounts.push({ kind: 'bind', source: asString(m.Source), target, readOnly })
  }
  return mounts
}

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
const covers = (outer: string, inner: string): boolean => {
  const o = posix.normalize(outer)
  return o === '/' || inner === o || inner.startsWith(`${o}/`)
}

/**
 * Inspect one live server on `networkName`: its container (image, mounts, names), each of its `fronts` (their names on
 * the same network fold into the aliases), and the server's own `SHOW port` / `data_directory` /
 * `unix_socket_directories` plus the data directory owner. Any unattestable fact throws.
 */
export async function inspectPgServerSpec(
  exec: DbPlantExecutor,
  input: {
    readonly live: PgLiveConnection
    readonly networkName: string
    readonly fronts: (serverNames: readonly string[]) => readonly string[]
    readonly signal: AbortSignal
  },
): Promise<PgServerSpec> {
  const { live, networkName, signal } = input
  const doc = await inspectDoc(exec, live.container, signal)
  const image = assertSafeLabImageReference(asString(doc.Image), 'lab fork pg server image')
  const serverNames = attestedNames(doc, networkName, `postgres container ${live.container}`)
  const aliases = new Set(serverNames)
  for (const front of input.fronts(serverNames)) {
    const frontDoc = await inspectDoc(exec, front, signal)
    for (const alias of attestedNames(frontDoc, networkName, `postgres front ${front}`))
      aliases.add(alias)
  }
  const sql = sqlRunner(live, exec)
  const show = async (setting: string): Promise<string> =>
    (await sql(`SHOW ${setting}`, 'read', signal)).trim()
  const portText = await show('port')
  const port = Number(portText)
  if (!Number.isInteger(port) || port < 1 || port > 65535 || String(port) !== portText)
    throw new Error(`lab fork pg: SHOW port answered ${JSON.stringify(portText)}`)
  const dataDirectory = assertPlainPath(await show('data_directory'), 'data_directory')
  const socketDirs = (await show('unix_socket_directories'))
    .split(',')
    .map(dir => dir.trim())
    .filter(dir => dir.startsWith('/'))
    .map(dir => assertPlainPath(dir, 'unix_socket_directories entry'))
  const owner = (
    await runAdmitted(exec, ['exec', live.container, 'stat', '-c', '%u:%g', dataDirectory], signal)
  ).trim()
  const user = assertValidNonRootNumericUser(owner, 'lab fork pg data directory owner')
  const hbaFile = assertPlainPath(await show('hba_file'), 'hba_file')
  const hbaText = await runAdmitted(exec, ['exec', live.container, 'cat', '--', hbaFile], signal)
  const hba = assertNetworkIndependentHba(hbaText, `${live.container}:${hbaFile}`)
  const authidSql = "SELECT has_table_privilege('pg_catalog.pg_authid', 'SELECT')"
  const authid = (await sql(authidSql, 'read', signal)).trim()
  if (authid !== 't' && authid !== 'f')
    throw new Error(`lab fork pg: pg_authid privilege answered ${JSON.stringify(authid)}`)
  const bootstrapRole = (
    await sql('SELECT rolname FROM pg_roles WHERE oid = 10', 'read', signal)
  ).trim()
  if (bootstrapRole === '' || bootstrapRole.includes('\n') || bootstrapRole.includes('\0'))
    throw new Error(`lab fork pg: bootstrap role answered ${JSON.stringify(bootstrapRole)}`)
  const rolePasswords: PgRolePasswords =
    authid === 't' ? { kind: 'dumped_hashes' } : { kind: 'attested_identities' }
  const mounts = mountsOf(doc)
  // The most specific live mount covering the data directory (the clone volume replaces exactly that mount).
  let covering: string | null = null
  for (const { target } of mounts) {
    const t = posix.normalize(target)
    if (covers(t, dataDirectory) && (covering === null || t.length > covering.length)) covering = t
  }
  const dataMount = assertPlainPath(covering ?? dataDirectory, 'data mount')
  return {
    live,
    image,
    port,
    user,
    dataDirectory,
    dataMount,
    socketDirs,
    mounts,
    aliases: [...aliases].sort(),
    bootstrapRole,
    rolePasswords,
    hba,
  }
}

/** Where the restore init container reads the dump and the live client authentication file. */
const S0_DUMP_TARGET = '/kovo-pg-s0.sql'
const S0_HBA_TARGET = '/kovo-pg-hba.conf'

/**
 * The init container's script (paths, port and the bootstrap role ride `--env`, never spliced into the script):
 * `initdb` as the live bootstrap role (so the dump's `GRANTED BY` grantors hold the same implicit ADMIN they hold live)
 * with local `trust` on a `/tmp` socket only and no TCP listener, restore, then install the live `pg_hba.conf`.
 */
const S0_RESTORE_SCRIPT = [
  'set -eu',
  'initdb --username="$KOVO_PGSU" --auth-local=trust --auth-host=scram-sha-256 ' +
    '--pgdata="$KOVO_PGDATA" >/dev/null',
  'pg_ctl --pgdata="$KOVO_PGDATA" --wait --silent ' +
    '--options="-c listen_addresses=\'\' -c unix_socket_directories=/tmp -p $KOVO_PGPORT" start',
  'psql --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --host=/tmp --port="$KOVO_PGPORT" ' +
    `--username="$KOVO_PGSU" --dbname=postgres --file=${S0_DUMP_TARGET} >/dev/null`,
  `cp ${S0_HBA_TARGET} "$KOVO_PGDATA/pg_hba.conf"`,
  'pg_ctl --pgdata="$KOVO_PGDATA" --wait --silent --mode=fast stop',
].join('\n')

const sqlIdent = (name: string): string => `"${name.replaceAll('"', '""')}"`
const sqlLiteral = (value: string): string => `'${value.replaceAll("'", "''")}'`

/**
 * The dump without its one `CREATE ROLE <bootstrap>;` (pg_dumpall emits every role's; the clone's `initdb` already
 * made the bootstrap role, whose `ALTER ROLE` still applies): it must sit in the roles section, before the first
 * `\connect`, else the dump is not one this restore understands and it throws.
 */
function withoutBootstrapCreate(dump: string, bootstrapRole: string): string {
  const lines = dump.split('\n')
  const connect = lines.findIndex(line => line.startsWith('\\connect '))
  const forms = new Set([
    `CREATE ROLE ${bootstrapRole};`,
    `CREATE ROLE ${sqlIdent(bootstrapRole)};`,
  ])
  const at = lines.findIndex((line, i) => (connect < 0 || i < connect) && forms.has(line))
  if (at < 0) throw new Error(`lab fork pg: the dump never creates bootstrap role ${bootstrapRole}`)
  return [...lines.slice(0, at), ...lines.slice(at + 1)].join('\n')
}

/**
 * The SQL the restore runs after the dump: each attested identity's password on its role (`attested_identities`:
 * the dump carries none). Two identities of one role with different passwords cannot both be the live one: it throws.
 */
function s0EpilogueSql(spec: PgServerSpec, identities: readonly PgLiveConnection[]): string {
  const passwords = new Map<string, string>()
  for (const identity of identities) {
    if (identity.container !== spec.live.container)
      throw new Error(`lab fork pg: identity ${identity.user} is not on ${spec.live.container}`)
    switch (identity.auth.kind) {
      case 'container_local':
        continue
      case 'password_env': {
        const { password } = identity.auth
        const prior = passwords.get(identity.user)
        if (password.includes('\u0000') || (prior !== undefined && prior !== password))
          throw new Error(`lab fork pg: role ${identity.user} has no single attested password`)
        passwords.set(identity.user, password)
        continue
      }
      default:
        assertNever(identity.auth)
    }
  }
  const statements = ['SET standard_conforming_strings = on;']
  switch (spec.rolePasswords.kind) {
    case 'dumped_hashes':
      break
    case 'attested_identities':
      for (const [role, password] of passwords)
        statements.push(`ALTER ROLE ${sqlIdent(role)} PASSWORD ${sqlLiteral(password)};`)
      break
    default:
      assertNever(spec.rolePasswords)
  }
  return `\n${statements.join('\n')}\n`
}

function labelArgs(io: PgForkIo, runId: string, role: string): string[] {
  return labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: role,
    ...io.supervisor.ownerExtraLabels(),
  })
}

async function removeContainer(io: PgForkIo, runId: string, name: string): Promise<void> {
  const removed = await io.supervisor.removeContainerOutcome(undefined, runId, name)
  if (removed === 'retained') throw new Error(`lab fork pg: container ${name} was not removed`)
  forgetAttachForkArtifact(io.supervisor, runId, { kind: 'container', name })
}

async function removeVolume(io: PgForkIo, runId: string, name: string): Promise<void> {
  await io.docker(['volume', 'rm', '--', name], new AbortController().signal)
  forgetAttachForkArtifact(io.supervisor, runId, { kind: 'volume', name })
}

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

/**
 * Freeze one live server's `S_0`: dump it (`pg_dumpall` through its own client identity, with role password hashes
 * when it reads `pg_authid`, else with each of `identities`' attested passwords) into a private file in a staging dir
 * under the run state dir, restore it into a fresh labelled volume inside a `--rm --network none` init container on the
 * server's image (as the data directory owner) that installs the live `pg_hba.conf`, and remove the staging dir in
 * `finally`. Any failure reaps the init container and the volume before rethrowing.
 */
export async function freezePgServerS0(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly spec: PgServerSpec
    /** Every attested client identity of this server (the spec's own included). */
    readonly identities: readonly PgLiveConnection[]
    readonly signal: AbortSignal
  },
): Promise<PgServerS0> {
  const { runId, spec, signal } = input
  const { live } = spec
  const epilogue = s0EpilogueSql(spec, input.identities)
  const stagingDir = mkdtempSync(join(io.supervisor.stateDir, 'pg-fork-s0-'))
  const volume = `kovo-lab-pgs0-${hex()}`
  const init = `kovo-lab-pgs0init-${hex()}`
  let initNamed = false
  let volumeCreated = false
  try {
    const noRolePasswords = spec.rolePasswords.kind === 'attested_identities'
    const dump = await runAdmitted(
      io.exec,
      [
        ...['exec', ...authEnv(live.auth, 'PGPASSWORD'), live.container, 'pg_dumpall'],
        ...(noRolePasswords ? ['--no-role-passwords'] : []),
        ...['--no-password', `--username=${live.user}`, `--database=${live.database}`],
      ],
      signal,
    )
    const dumpFile = assertPlainPath(join(stagingDir, 'dump.sql'), 'S_0 dump file')
    const hbaFile = assertPlainPath(join(stagingDir, 'pg_hba.conf'), 'S_0 hba file')
    // Readable by the init container's non-root uid whatever the host umask (its `0700` staging dir stays private).
    writeFileSync(dumpFile, `${withoutBootstrapCreate(dump, spec.bootstrapRole)}${epilogue}`)
    writeFileSync(hbaFile, spec.hba)
    chmodSync(dumpFile, 0o644)
    chmodSync(hbaFile, 0o644)
    const labels = labelArgs(io, runId, 'pg-s0')
    writeAheadAttachFork(io.supervisor, runId, { kind: 'volume', name: volume })
    await createLabVolumeClone(io.docker, { volumeName: volume, labels }, signal)
    volumeCreated = true
    const argv = [
      ...['run', '--rm', '--pull=never', '--name', init, '--network', 'none', '--user', spec.user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--tmpfs', '/tmp', ...labels],
      ...['--env', `KOVO_PGDATA=${spec.dataDirectory}`, '--env', `KOVO_PGPORT=${spec.port}`],
      ...['--env', `KOVO_PGSU=${spec.bootstrapRole}`],
      ...['--mount', `type=volume,source=${volume},target=${spec.dataMount}`],
      ...['--mount', `type=bind,source=${dumpFile},target=${S0_DUMP_TARGET},readonly`],
      ...['--mount', `type=bind,source=${hbaFile},target=${S0_HBA_TARGET},readonly`],
      ...['--entrypoint', 'sh', '--', spec.image, '-c', S0_RESTORE_SCRIPT],
    ]
    assertSandboxRuleArgv(argv, 'lab')
    writeAheadAttachFork(io.supervisor, runId, { kind: 'container', name: init })
    initNamed = true
    await io.docker(argv, signal)
    forgetAttachForkArtifact(io.supervisor, runId, { kind: 'container', name: init })
    return { spec, volume }
  } catch (err) {
    const failures: unknown[] = [err]
    if (initNamed) await removeContainer(io, runId, init).catch((e: unknown) => failures.push(e))
    if (volumeCreated) await removeVolume(io, runId, volume).catch((e: unknown) => failures.push(e))
    else forgetAttachForkArtifact(io.supervisor, runId, { kind: 'volume', name: volume })
    throwAll(failures, `lab fork pg: freezing S_0 of ${live.container} and its cleanup failed`)
    throw err
  } finally {
    rmSync(stagingDir, { recursive: true, force: true })
  }
}

/** Remove a frozen `S_0` volume (after every fork cloned from it is gone). */
export async function dropPgServerS0(io: PgForkIo, runId: string, s0: PgServerS0): Promise<void> {
  await removeVolume(io, runId, s0.volume)
}

/**
 * One resource a fork's isolation created, in creation order: an engine object, a live peer's endpoint on the fork
 * bridge (`attachment`, named before it connects), or the fork sinkhole's private sensor dir and host stream.
 */
type ForkPgResource =
  | { readonly kind: 'network'; readonly name: string }
  | { readonly kind: 'container'; readonly name: string }
  | { readonly kind: 'volume'; readonly name: string }
  | { readonly kind: 'attachment'; readonly network: string; readonly container: string }
  | { readonly kind: 'sensor_dir'; readonly path: string }
  | { readonly kind: 'host_stream'; readonly close: () => Promise<void> }

/** A fork's isolation resources: every step records what it created, {@link stopForkPgIsolation} reaps them all. */
export interface ForkPgLedger {
  readonly runId: string
  readonly created: ForkPgResource[]
}

/**
 * A started fork isolation: its bridge, per frozen live server the clone answering its names there, and the resolver
 * the fork primary launches with (the bridge's own sinkhole, or the engine's).
 */
export interface ForkPgIsolation {
  readonly network: string
  readonly clones: readonly { readonly live: PgLiveConnection; readonly container: string }[]
  readonly resolver: LabContainerResolver
}

/** Poll `argv` (an admitted `exec` readiness probe) until it succeeds; throws its last failure at the deadline. */
async function waitUntilReady(
  io: PgForkIo,
  argv: string[],
  readyTimeoutMs: number,
  signal: AbortSignal,
): Promise<void> {
  const deadline = Date.now() + readyTimeoutMs
  for (;;) {
    signal.throwIfAborted()
    try {
      await io.docker(argv, AbortSignal.any([signal, AbortSignal.timeout(readyTimeoutMs)]))
      return
    } catch (err) {
      if (Date.now() >= deadline)
        throw new Error(`lab fork pg: ${argv[1]} not ready after ${readyTimeoutMs}ms`, {
          cause: err,
        })
    }
    await delay(150, undefined, { signal })
  }
}

/** The hardened `docker run` argv of one cloned server, only on `network`, answering every live name. */
function clonedServerRunArgs(
  io: PgForkIo,
  input: { runId: string; name: string; network: string; volume: string; spec: PgServerSpec },
): string[] {
  const { spec } = input
  const tmpfs = ['/tmp', ...spec.socketDirs.filter(dir => dir !== '/tmp')].flatMap(dir => [
    '--tmpfs',
    dir,
  ])
  return [
    ...['run', '-d', '--pull=never', '--name', input.name, '--network', input.network],
    ...spec.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--user', spec.user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', ...tmpfs, ...labelArgs(io, input.runId, 'fork-pg')],
    ...['--mount', `type=volume,source=${input.volume},target=${spec.dataMount}`],
    ...['--entrypoint', 'postgres', '--', spec.image, '-D', spec.dataDirectory],
    ...['-p', String(spec.port), '-c', 'listen_addresses=*'],
  ]
}

/**
 * Create the fork's `--internal` bridge, start its own sinkhole first when the plan names one, and, per frozen server,
 * clone its `S_0` volume and serve the clone ONLY on that bridge; then dual-home every attested bridgeable live peer
 * onto it (`lab-fork-pg-bridge.ts`); resolves once every clone accepts connections. Every resource lands in `ledger`
 * (the caller reaps it with {@link stopForkPgIsolation} whatever fails).
 */
export async function startForkPgIsolation(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly servers: readonly PgServerS0[]
    /** Live peers the bridge carries (`attestPgForkPeers`); never a live server or a front of one. */
    readonly peers: readonly PgForkBridgePeer[]
    readonly resolver: ForkPgResolverPlan
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkPgLedger,
): Promise<ForkPgIsolation> {
  const { runId, signal } = input
  const network = `kovo-lab-forknet-${hex()}`
  // The one lab-bridge path: an allocator-pinned `10.220.0.0/18` block, `inhibit_ipv4` (no host gateway address).
  // The bridge holds the fork app, one clone per server and each bridged peer (relay + sinkhole ride the infra headroom).
  const owner = labOwnerLabelArgs(io.supervisor.ownerExtraLabels())
  const { subnet } = await createLabNetworkOnSubnetSlot({
    docker: io.docker,
    runId,
    networkName: network,
    serviceCount: 1 + input.servers.length + input.peers.length,
    extraLabelArgs: ['--label', `${LAB_LABELS.role}=fork`, ...owner],
    signal,
  })
  ledger.created.push({ kind: 'network', name: network })
  let resolver: LabContainerResolver
  switch (input.resolver.kind) {
    case 'engine_internal':
      resolver = { kind: 'engine_internal', reason: 'sinkhole_not_bound' }
      break
    case 'fork_sinkhole': {
      const { spec } = input.resolver
      resolver = await startForkSinkhole(io, { runId, network, subnet, spec, signal }, ledger)
      break
    }
    default:
      resolver = assertNever(input.resolver)
  }
  const clones: { live: PgLiveConnection; container: string }[] = []
  for (const { spec, volume: s0 } of input.servers) {
    const volume = `kovo-lab-forkpgvol-${hex()}`
    const labels = labelArgs(io, runId, 'fork-pg')
    writeAheadAttachFork(io.supervisor, runId, { kind: 'volume', name: volume })
    try {
      await createLabVolumeClone(io.docker, { volumeName: volume, labels }, signal)
    } catch (err) {
      forgetAttachForkArtifact(io.supervisor, runId, { kind: 'volume', name: volume })
      throw err
    }
    ledger.created.push({ kind: 'volume', name: volume })
    const into = {
      kind: 'volume',
      volumeName: volume,
      volumeNonce: '',
      dataDir: spec.dataMount,
      baselineVolume: null,
      user: spec.user,
    } as const
    const context = 'lab fork pg S_0 clone'
    await copyIntoLabVolumeClone(
      io.docker,
      { into, fromVolume: s0, imageName: spec.image, labels, context },
      signal,
    )
    const name = `kovo-lab-forkpg-${hex()}`
    const argv = clonedServerRunArgs(io, { runId, name, network, volume, spec })
    assertSandboxRuleArgv(argv, 'lab')
    writeAheadAttachFork(io.supervisor, runId, { kind: 'container', name })
    ledger.created.push({ kind: 'container', name })
    await io.docker(argv, signal)
    clones.push({ live: spec.live, container: name })
  }
  await connectForkBridgePeers(io, { network, peers: input.peers, signal }, ledger)
  for (const [at, { container }] of clones.entries()) {
    const port = String(input.servers[at]?.spec.port)
    const probe = ['exec', container, 'pg_isready', '--host=127.0.0.1', `--port=${port}`, '--quiet']
    await waitUntilReady(io, probe, input.readyTimeoutMs, signal)
  }
  return { network, clones, resolver }
}

/** The relay sidecar's image: the lab proxy's own Node image (the script needs only `node`), or an operator override. */
export type LabForkRelayImage =
  | { readonly kind: 'lab_proxy_default' }
  | { readonly kind: 'override'; readonly image: string }

function relayImageOf(image: LabForkRelayImage): string {
  switch (image.kind) {
    case 'lab_proxy_default':
      return LAB_PROXY_IMAGE_DEFAULT
    case 'override':
      return image.image
    default:
      return assertNever(image)
  }
}

/** How the host reaches the relay: by name on the live network (the lab proxy dials it), or a loopback port. */
export type ForkIngressExposure =
  | { readonly kind: 'live_network' }
  | { readonly kind: 'loopback_publish' }

/**
 * The relay script: it snapshots its IPv4 addresses at start (only the live network's and loopback: it joins the fork
 * bridge after it listens), listens on each, and pipes every connection to the fork app's attested address.
 */
const FORK_INGRESS_RELAY_SCRIPT = [
  "'use strict'",
  "const net=require('net'),os=require('os')",
  'const cfg=JSON.parse(process.argv[1])',
  'const hosts=[...new Set(Object.values(os.networkInterfaces()).flat()',
  "  .filter(a=>a.family==='IPv4'||a.family===4).map(a=>a.address))]",
  'for(const h of hosts)net.createServer(c=>{const u=net.connect(cfg.targetPort,cfg.targetHost)',
  '  const kill=()=>{c.destroy();u.destroy()}',
  "  c.on('error',kill);u.on('error',kill);c.on('close',kill);u.on('close',kill)",
  '  c.pipe(u);u.pipe(c)}).listen(cfg.listenPort,h)',
].join('\n')

/**
 * Start the fork's one-way ingress: the relay runs on `liveNetwork` (publishing `127.0.0.1:0:<port>` for
 * `loopback_publish`), proves it listens, then joins the fork bridge to dial `target`'s attested address there.
 */
export async function startForkIngressRelay(
  io: PgForkIo,
  input: {
    readonly runId: string
    readonly liveNetwork: string
    readonly forkNetwork: string
    readonly target: string
    readonly port: number
    readonly exposure: ForkIngressExposure
    readonly image: LabForkRelayImage
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkPgLedger,
): Promise<{ readonly container: string }> {
  const { runId, signal, port } = input
  const raw = await io.docker(
    ['inspect', '--format', '{{json .NetworkSettings.Networks}}', input.target],
    signal,
  )
  const ep = endpointOn(JSON.parse(raw.trim()) as unknown, input.forkNetwork, input.target)
  const targetHost = asString(ep.IPAddress)
  if (!isRfc1918Ipv4(targetHost))
    throw new Error(`lab fork relay: ${input.target} has no private IPv4 on ${input.forkNetwork}`)
  const user = assertValidNonRootNumericUser(DEFAULT_UNPRIVILEGED_LAB_USER, 'lab fork relay user')
  const image = assertSafeLabImageReference(relayImageOf(input.image), 'lab fork relay')
  const name = `kovo-lab-forkrelay-${hex()}`
  const publish =
    input.exposure.kind === 'loopback_publish' ? ['--publish', `127.0.0.1:0:${port}`] : []
  const config = JSON.stringify({ listenPort: port, targetHost, targetPort: port })
  const argv = [
    ...['run', '-d', '--pull=never', '--name', name, '--network', input.liveNetwork, ...publish],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', '--log-driver', 'none', ...labelArgs(io, runId, 'fork-relay')],
    ...['--', image, 'node', '-e', FORK_INGRESS_RELAY_SCRIPT, config],
  ]
  assertSandboxRuleArgv(argv, 'relay')
  writeAheadAttachFork(io.supervisor, runId, { kind: 'container', name })
  ledger.created.push({ kind: 'container', name })
  await io.docker(argv, signal, 'relay')
  const probeJs =
    `const s=require('net').connect(${port},'127.0.0.1',()=>{s.end();process.exit(0)});` +
    "s.on('error',()=>process.exit(1))"
  await waitUntilReady(io, ['exec', name, 'node', '-e', probeJs], input.readyTimeoutMs, signal)
  await io.docker(['network', 'connect', input.forkNetwork, name], signal)
  return { container: name }
}

/**
 * Reap every resource `ledger` holds, newest first (bridged peers detached, the sinkhole's host stream closed, containers
 * through the supervisor, then volumes and the sensor dir, then the bridge, which every endpoint has left by then),
 * dropping each from the ledger and the run record once gone; rejects with every failure (idempotent). A bridge with
 * a peer that failed to detach is never removed: it stays ledgered (and in the run record) for a retry or recovery.
 */
export async function stopForkPgIsolation(io: PgForkIo, ledger: ForkPgLedger): Promise<void> {
  const failures: unknown[] = []
  const signal = new AbortController().signal
  const pinned = new Set<string>()
  for (const resource of [...ledger.created].reverse()) {
    try {
      switch (resource.kind) {
        case 'container':
          await removeContainer(io, ledger.runId, resource.name)
          break
        case 'volume':
          await removeVolume(io, ledger.runId, resource.name)
          break
        case 'network':
          if (pinned.has(resource.name))
            throw new Error(`network rm ${resource.name} skipped: a bridged peer failed to detach`)
          await io.docker(['network', 'rm', resource.name], signal)
          releaseLabNetworkSubnet(resource.name)
          break
        case 'attachment':
          await disconnectForkBridgePeer(io, resource.network, resource.container, signal).catch(
            (err: unknown) => {
              pinned.add(resource.network)
              throw err
            },
          )
          break
        case 'sensor_dir':
          rmSync(resource.path, { recursive: true, force: true })
          break
        case 'host_stream':
          await resource.close()
          break
        default:
          assertNever(resource)
      }
      ledger.created.splice(ledger.created.indexOf(resource), 1)
    } catch (error) {
      failures.push(error)
    }
  }
  throwAll(failures, `lab fork pg: reaping the isolation of a run ${ledger.runId} fork failed`)
}
