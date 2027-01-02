/**
 * Universal target log reader (`layer: runtime`): the ONE host path from a lab target's server stdout / stderr and its
 * database query log to a caller, always through the log-only sanitizer (`log-sanitizer.ts`). Engine primitives only,
 * every argv admitted by SANDBOX-RULE (role `lab`), no framework or app knowledge:
 *   - server: `docker logs --timestamps --tail <n + 1> <ctr>` through a bounded tail-keep ring (the extra line tells a
 *     cut window from an exact one, reported as `truncated`), host-side RFC 3339
 *     filtering (`sinceEpochMs` / cursor) and a case-insensitive literal `grep` matched on the SANITIZED line (so a
 *     grep can never probe a redacted value); a `none` log driver is the typed `log_driver_none`;
 *   - secrets: before any line leaves, the reader resolves the target's facts (`discoverTargetLogFacts`): its server
 *     container, its compose project's DB logins (`labDbConnections`) and the env values of every lab / DB container
 *     (`labContainerEnvValues`); its sanitizer registers them beside the run's own secrets. A fact the engine cannot
 *     answer withholds every line (`read_error`), never a weaker redaction;
 *   - SQL: those lab DB logins arm the engine's own statement log on the first SQL read and `dispose()` restores it
 *     (`target-log-sql-arm.ts`, crash-safe). Postgres logs to the DB container's stderr, MySQL / MariaDB to
 *     `mysql.general_log`, and Kovo's own sessions are never logged; SQLite has no server query log
 *     (`sqlite_no_server_query_log`).
 * `source: 'all'` keeps the server lines when the SQL channel alone fails, and says why in `sqlUnavailableReason`.
 * Fail closed: no sanitizer is `sanitizer_unavailable`, no resolvable target `no_lab_target`, a timed-out engine call
 * `read_timeout`, any other engine failure `read_error`; a caller abort propagates.
 */
import ipaddr from 'ipaddr.js'
import { isLoopbackLiteral, stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import type {
  LogSanitizerPort,
  SqlLogUnavailableReason,
  TargetLogCursor,
  TargetLogQuery,
  TargetLogReaderPort,
  TargetLogReadResult,
  TargetLogSource,
  TargetLogUnavailability,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import {
  TARGET_LOG_READ_MAX_BYTES,
  TARGET_LOG_READ_MAX_LINES,
  TARGET_LOG_READ_TIMEOUT_MS,
  TARGET_SQL_LOG_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import {
  listSqliteFiles,
  runEngineArgvTail,
  type EngineArgvTail,
} from './container-engine-runner.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { composeProjectLabels, labDbConnections } from './lab-db-plant-startup.ts'
import { inspectEngineContainers } from './lab-engine-list.ts'
import { portClaimantsAmong } from './lab-netns-owner.ts'
import type { PortClaimant } from './lab-netns-owner.ts'
import {
  createLogLineStream,
  createTargetLogSanitizer,
  labContainerEnvValues,
  serverLineSanitize,
  sqlLineSanitize,
  type LogLineSanitize,
  type TargetLogSecretSources,
} from './log-sanitizer.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { createSqlLogArms, unloggedArgv, type ArmedSqlLog } from './target-log-sql-arm.ts'
import { sharedWork } from './until-aborted.ts'

export type { TargetLogReaderPort }

/** Runs one admitted lab argv keeping the newest `maxBytes` of output (`logs` merges the container's stderr). */
export interface TargetLogEngine {
  run(argv: readonly string[], signal: AbortSignal, maxBytes: number): Promise<EngineArgvTail>
  /** Keeps nothing but the names, so no limit on output applies. */
  readonly listSqliteFiles: DbPlantExecutor['listSqliteFiles']
}

/** The live engine binding: the engine runner under the `lab` role. */
export function labTargetLogEngine(env: NodeJS.ProcessEnv): TargetLogEngine {
  return {
    run: (argv, signal, maxBytes) => runEngineArgvTail(argv, signal, 'lab', env, maxBytes),
    listSqliteFiles: (query, signal) => listSqliteFiles(query, signal, env),
  }
}

/**
 * `lab`: a target this runner booted (its server and every lab container). `attach`: a running compose project resolved
 * from the target's loopback origin.
 */
export type TargetLogTarget =
  | {
      readonly kind: 'lab'
      readonly serverContainer: string
      readonly containers: readonly string[]
    }
  | { readonly kind: 'attach'; readonly origin: string }

/** The run's own secret sources; the target's own (container env values, DB logins) are discovered by the reader. */
export type RunLogSecretSources = Pick<
  TargetLogSecretSources,
  'runSecrets' | 'brokerSecrets' | 'canaryValues'
>

/** What a run hands the reader; `secrets` undefined fails every read closed (`sanitizer_unavailable`). */
export interface TargetLogReaderOptions {
  readonly secrets: RunLogSecretSources | undefined
  /** The run's target origin, attached (a running compose project) when no lab runner booted it. */
  readonly attachOrigin: string
}

/** What one target's logs are read from, and what its lines must never carry; resolved before any line leaves. */
export interface TargetLogFacts {
  readonly serverContainer: string
  /** The target's lab DB logins (`labDbConnections`): their passwords are secrets and their engines the SQL log. */
  readonly dbConnections: readonly DbConnection[]
  /** Env values of the server, lab and DB containers (`labContainerEnvValues`). */
  readonly containerEnvValues: readonly string[]
}

export interface TargetLogReaderInput {
  readonly secrets: RunLogSecretSources | undefined
  /** Resolves the target's facts once per reader (live: `discoverTargetLogFacts`); a throw withholds every line. */
  readonly facts: (exec: DbPlantExecutor, signal: AbortSignal) => Promise<TargetLogFacts>
  readonly engine: TargetLogEngine
  /** The lab state dir: a restore owed to a DB server is ledgered there before its statement log is armed. */
  readonly stateDir: string
}

/** A log channel: the server's stdout / stderr or the DB engine's statement log. */
export type TargetLogChannel = 'server' | 'sql'
type Channel = TargetLogChannel

/** One sanitized line and its stamp (ns since epoch; an unstamped line inherits its predecessor's). */
export interface TimedLine {
  readonly channel: Channel
  readonly ns: bigint
  readonly text: string
}

export type SqlStatus =
  | {
      readonly status: 'live' | 'armed_now'
      readonly lines: readonly TimedLine[]
      readonly truncated: boolean
    }
  | { readonly status: 'unavailable'; readonly reason: SqlLogUnavailableReason }

const NS_PER_MS = 1_000_000n

type ReadFailureReason = Exclude<TargetLogUnavailability['reason'], 'sql_log_unavailable'>

class TargetLogUnavailable extends Error {
  readonly reason: ReadFailureReason

  constructor(reason: ReadFailureReason) {
    super(`target log unavailable: ${reason}`)
    this.reason = reason
  }
}

/** Why the SQL channel of a `source: 'all'` read failed, when its own read threw. */
function sqlFailureReason(err: unknown, timedOut: boolean): SqlLogUnavailableReason {
  if (err instanceof TargetLogUnavailable && err.reason === 'log_driver_none') return err.reason
  return timedOut ? 'read_timeout' : 'read_error'
}

// ------------------------------------------------------------------------------------------------ cursor + time

export interface CursorState {
  readonly server: bigint | null
  readonly sql: bigint | null
}

function encodeCursor(c: CursorState): TargetLogCursor {
  const json = JSON.stringify({ s: c.server?.toString() ?? null, q: c.sql?.toString() ?? null })
  return Buffer.from(json, 'utf8').toString('base64url')
}

const NO_CURSOR: CursorState = { server: null, sql: null }

/** A cursor this module minted; anything else is a `read_error` (never a silent full re-read). */
export function decodeCursor(cursor: TargetLogCursor | undefined): CursorState {
  if (cursor === undefined) return NO_CURSOR
  const raw = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as unknown
  const field = (v: unknown): bigint | null => {
    if (v === null) return null
    if (typeof v !== 'string' || v.length === 0 || [...v].some(ch => ch < '0' || ch > '9'))
      throw new TargetLogUnavailable('read_error')
    return BigInt(v)
  }
  if (typeof raw !== 'object' || raw === null) throw new TargetLogUnavailable('read_error')
  const { s, q } = raw as { s?: unknown; q?: unknown }
  return { server: field(s ?? null), sql: field(q ?? null) }
}

/** ns since epoch of an RFC 3339 stamp (`2026-01-02T03:04:05.123456789Z` / `+hh:mm`), or null. */
function rfc3339Ns(token: string): bigint | null {
  if (token.length < 20 || token[10] !== 'T') return null
  let i = 19
  let frac = ''
  if (token[i] === '.') {
    i += 1
    while (i < token.length && token[i]! >= '0' && token[i]! <= '9') frac += token[i++]
  }
  const ms = Date.parse(token.slice(0, 19) + token.slice(i))
  if (!Number.isFinite(ms)) return null
  return BigInt(ms) * NS_PER_MS + BigInt(frac.padEnd(9, '0').slice(0, 9))
}

/** The length of `line`'s leading engine stamp, its separator included (0: unstamped). */
function stampLength(line: string): number {
  const space = line.indexOf(' ')
  const token = space === -1 ? line : line.slice(0, space)
  return rfc3339Ns(token) === null ? 0 : Math.min(token.length + 1, line.length)
}

/**
 * `sanitize` over what the container wrote, never over the stamp the engine put before it: an SQL literal an earlier
 * line left open would mask the stamp too, and the line could no longer be ordered or polled.
 */
const sanitizeAfterStamp =
  (sanitize: LogLineSanitize): LogLineSanitize =>
  (line, clipped) => {
    const at = stampLength(line)
    return line.slice(0, at) + sanitize(line.slice(at), clipped)
  }

/** Stamps every line by its first token; an unstamped line inherits the previous stamp (0 at the start). */
function stampLines(channel: Channel, lines: readonly string[]): TimedLine[] {
  let last = 0n
  return lines.map(text => {
    const space = text.indexOf(' ')
    const ns = rfc3339Ns(space === -1 ? text : text.slice(0, space))
    if (ns !== null) last = ns
    return { channel, ns: last, text }
  })
}

// ------------------------------------------------------------------------------------------------ assembly

function positiveTail(tail: number | undefined): number {
  return tail !== undefined && Number.isSafeInteger(tail) && tail > 0
    ? tail
    : TARGET_LOG_READ_MAX_LINES
}

export interface AssembleInput {
  readonly source: TargetLogSource
  readonly query: TargetLogQuery
  readonly cursor: CursorState
  readonly lines: readonly TimedLine[]
  readonly truncated: boolean
  readonly sql: SqlStatus | null
}

/** Since / cursor / grep filtering, time-ordered merge and tail: shared by every reader. */
export function assemble(input: AssembleInput): TargetLogReadResult {
  const { query, cursor } = input
  const since =
    query.sinceEpochMs === undefined ? null : BigInt(Math.floor(query.sinceEpochMs)) * NS_PER_MS
  const needle = query.grep?.toLowerCase() ?? ''
  const after = (l: TimedLine): boolean => {
    const mark = l.channel === 'server' ? cursor.server : cursor.sql
    return mark === null || l.ns > mark
  }
  const filtered = input.lines
    .filter(l => (since === null || l.ns >= since) && after(l))
    .filter(l => needle.length === 0 || l.text.toLowerCase().includes(needle))
    .map((l, order) => ({ l, order }))
    .sort((a, b) => (a.l.ns === b.l.ns ? a.order - b.order : a.l.ns < b.l.ns ? -1 : 1))
    .map(({ l }) => l)
  const tail = positiveTail(query.tail)
  const requested = filtered.slice(Math.max(0, filtered.length - tail))
  const maxOf = (channel: Channel, prev: bigint | null): bigint | null =>
    filtered.reduce<bigint | null>(
      (m, l) => (l.channel === channel && (m === null || l.ns > m) ? l.ns : m),
      prev,
    )
  const next = encodeCursor({
    server: maxOf('server', cursor.server),
    sql: maxOf('sql', cursor.sql),
  })
  const sqlFields =
    input.sql === null
      ? {}
      : input.sql.status === 'unavailable'
        ? { sqlStatus: 'unavailable' as const, sqlUnavailableReason: input.sql.reason }
        : { sqlStatus: input.sql.status }
  return {
    available: true,
    source: input.source,
    lines: requested.map(l => l.text),
    cursor: next,
    truncated: input.truncated || requested.length < filtered.length,
    ...sqlFields,
  }
}

// ------------------------------------------------------------------------------------------------ attach resolver

/** The addresses a client may dial for `origin`'s host: `localhost` is either loopback address. */
function dialedAddresses(origin: string): readonly string[] {
  const host = stripBracketsAndZone(new URL(origin).hostname)
  return host === 'localhost' ? ['127.0.0.1', '::1'] : [host]
}

/**
 * Whether a port published on `hostIp` answers at `dialed`: unset is every address, an unspecified address every one of
 * its own family, and any other only itself.
 */
function bindAnswersAt(hostIp: string, dialed: string): boolean {
  if (hostIp === '') return true
  const bound = stripBracketsAndZone(hostIp)
  if (!ipaddr.isValid(bound) || !ipaddr.isValid(dialed)) return false
  const [bind, address] = [ipaddr.process(bound), ipaddr.process(dialed)]
  if (address.kind() !== bind.kind()) return false
  return bind.range() === 'unspecified' || address.toString() === bind.toString()
}

/** Whether a port published on `hostIp` may answer `origin`: at one address it dials, though not at every one. */
export const bindReachesOrigin = (hostIp: string, origin: string): boolean =>
  dialedAddresses(origin).some(dialed => bindAnswersAt(hostIp, dialed))

/**
 * Whether bindings on `hostIps` answer at EVERY address `origin` dials. A container bound to `127.0.0.1` alone does not
 * own `localhost`: another process can listen on `[::1]` at the same port.
 */
export const bindingsCoverOrigin = (hostIps: readonly string[], origin: string): boolean =>
  dialedAddresses(origin).every(dialed => hostIps.some(ip => bindAnswersAt(ip, dialed)))

/**
 * How a container's `NetworkSettings.Ports` answers `origin`: `owns` it by one tcp container port bound at every address
 * the origin dials, only `reaches` it at some address, or `none`.
 */
export type OriginPublication =
  | { readonly kind: 'owns'; readonly containerPort: number }
  | { readonly kind: 'reaches' }
  | { readonly kind: 'none' }

export function originPublicationOf(portMap: unknown, origin: string): OriginPublication {
  const hostPort = attachOriginPort(origin)
  let reaches = false
  for (const [key, bindings] of Object.entries((portMap ?? {}) as Record<string, unknown>)) {
    const [port, proto] = key.split('/')
    if (proto !== 'tcp' || !Array.isArray(bindings)) continue
    const hostIps = (bindings as { HostIp?: unknown; HostPort?: unknown }[])
      .filter(b => b.HostPort === hostPort)
      .map(b => (typeof b.HostIp === 'string' ? b.HostIp : ''))
    const containerPort = Number(port)
    if (containerPort > 0 && bindingsCoverOrigin(hostIps, origin))
      return { kind: 'owns', containerPort }
    reaches ||= hostIps.some(ip => bindReachesOrigin(ip, origin))
  }
  return { kind: reaches ? 'reaches' : 'none' }
}

export type AttachResolution =
  | { readonly kind: 'resolved'; readonly server: string; readonly project: string | null }
  | { readonly kind: 'unresolved'; readonly detail: string }

const run = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/** The host port an attached `origin` (a valid URL) is published on. */
export function attachOriginPort(origin: string): string {
  const url = new URL(origin)
  return url.port || (url.protocol === 'https:' ? '443' : '80')
}

/** A running container that publishes `origin`'s port on an address `origin` dials. */
interface OriginPublisher {
  readonly id: string
  readonly labels: Record<string, unknown>
  /** Whether it answers at every address `origin` dials. */
  readonly owns: boolean
  /** `unattested`: it runs in the network of another container, which is not known to publish the port. */
  readonly netns: PortClaimant<never>['netns']
}

/**
 * Every {@link OriginPublisher} of `origin`, without the containers that only run in the network of another one
 * (`lab-netns-owner.ts`); an engine fault rejects.
 */
export async function originPublishers(
  exec: Pick<DbPlantExecutor, 'run'>,
  origin: string,
  signal: AbortSignal,
): Promise<readonly OriginPublisher[]> {
  const format =
    '[{{json .ID}},{{json .NetworkSettings.Ports}},{{json .Config.Labels}},{{json .Name}},{{json .HostConfig.NetworkMode}}]'
  const lines = await inspectEngineContainers(exec, 'running', format, signal)
  const listed = lines.map(line => {
    const [id, ports, labels, name, networkMode] = JSON.parse(line) as unknown[]
    if (typeof id !== 'string')
      throw new Error('container engine: an inspected container has no Id')
    return {
      ...{ id, name: typeof name === 'string' ? name : '', networkMode },
      labels: (labels ?? {}) as Record<string, unknown>,
      publication: originPublicationOf(ports, origin).kind,
    }
  })
  return portClaimantsAmong(listed, c => c.publication !== 'none').map(
    ({ container: { id, labels, publication }, netns }) => ({
      ...{ id, labels, netns },
      owns: publication === 'owns',
    }),
  )
}

/** The compose projects a container's labels name (Compose's own, or podman's), once each. */
export function composeProjectsOf(labels: Readonly<Record<string, unknown>>): string[] {
  const named = composeProjectLabels('podman').map(label => labels[label])
  return [...new Set(named.filter((v): v is string => typeof v === 'string' && v.length > 0))]
}

/**
 * The ONE running container publishing a loopback `origin`'s port, and its compose project (`com.docker.compose.project`
 * or podman's `io.podman.compose.project`). Podman-safe: lists every running container and matches the published
 * port bindings host-side (`inspect`), never through an engine `ps --filter publish=` that a compat API may ignore.
 * No holder, several holders, one that answers at only some of the addresses `origin` dials (`localhost` is both loopback
 * families), one in the network of a container that is not known to publish the port, or a holder in several projects is
 * `unresolved` (fail closed, never guessed).
 */
export async function resolveAttachContainersByOrigin(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<AttachResolution> {
  const url = URL.parse(origin)
  if (url === null) return { kind: 'unresolved', detail: 'origin is not a URL' }
  if (!isLoopbackLiteral(url.hostname))
    return { kind: 'unresolved', detail: 'origin host is not loopback' }
  const port = attachOriginPort(origin)
  const [holder, ...others] = await originPublishers(exec, origin, signal)
  if (holder === undefined || others.length > 0) {
    const count = holder === undefined ? 0 : others.length + 1
    return { kind: 'unresolved', detail: `${count} running containers publish port ${port}` }
  }
  if (holder.netns === 'unattested')
    return {
      kind: 'unresolved',
      detail: `port ${port} is published in the network of a container that is not known to publish it`,
    }
  if (!holder.owns)
    return {
      kind: 'unresolved',
      detail: `port ${port} is published on only some addresses the origin dials`,
    }
  const [project, ...rest] = composeProjectsOf(holder.labels)
  if (rest.length > 0)
    return { kind: 'unresolved', detail: 'the port holder names several compose projects' }
  return { kind: 'resolved', server: holder.id, project: project ?? null }
}

/** Whether `origin` can name an attached target at all: a URL whose host is a loopback literal (else never resolvable). */
export function isAttachableOrigin(origin: string): boolean {
  const url = URL.parse(origin)
  return url !== null && isLoopbackLiteral(url.hostname)
}

/**
 * The live facts of `target`: its server container, its compose project's DB logins (`labDbConnections`; a lab this
 * runner booted is no compose project and has none) and the env values of every lab / DB container. Fail closed: an
 * unresolvable attach origin is `no_lab_target`; a skipped DB discovery or an unreadable env throws (the reader
 * withholds every line rather than redact with fewer needles).
 */
export async function discoverTargetLogFacts(
  exec: DbPlantExecutor,
  target: TargetLogTarget,
  signal: AbortSignal,
): Promise<TargetLogFacts> {
  let server: string
  let project: string | null
  let containers: readonly string[]
  switch (target.kind) {
    case 'lab':
      server = target.serverContainer
      project = null
      containers = target.containers
      break
    case 'attach': {
      const resolved = await resolveAttachContainersByOrigin(exec, target.origin, signal)
      if (resolved.kind === 'unresolved') throw new TargetLogUnavailable('no_lab_target')
      server = resolved.server
      project = resolved.project
      containers = []
      break
    }
    default:
      return assertNever(target)
  }
  let dbConnections: readonly DbConnection[] = []
  if (project !== null) {
    // `podman` names both compose project labels (the attach resolver reads the same pair).
    const scope = { kind: 'compose_project', project, runtime: 'podman' } as const
    const found = await labDbConnections(exec, scope, signal)
    if (found.kind === 'skipped')
      throw new Error(`target log reader: lab DB discovery skipped (${found.reason})`)
    dbConnections = found.conns
  }
  const docker: DockerRunner = (args, s) => run(exec, args, s ?? signal)
  const envOf = new Set([server, ...containers, ...dbConnections.map(c => c.container)])
  const containerEnvValues: string[] = []
  for (const container of envOf)
    containerEnvValues.push(...(await labContainerEnvValues(docker, container, signal)))
  return { serverContainer: server, dbConnections, containerEnvValues }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled target log target ${JSON.stringify(value)}`)
}

// ------------------------------------------------------------------------------------------------ reader

/**
 * The sanitized, bounded server / SQL log reader of one lab target (module doc). Reads never mutate app state beyond
 * the engine's own query-log settings, which `dispose()` restores (idempotent; every restore is attempted, failures
 * surface as one `AggregateError`).
 */
export function createTargetLogReader(input: TargetLogReaderInput): TargetLogReaderPort {
  const { engine, secrets } = input
  const exec: DbPlantExecutor = {
    run: async (argv, signal) => {
      const out = await engine.run(argv, signal, TARGET_LOG_READ_MAX_BYTES)
      if (out.truncated) throw new Error(`engine output past ${TARGET_LOG_READ_MAX_BYTES} bytes`)
      return out.bytes.toString('utf8')
    },
    listSqliteFiles: (query, signal) => engine.listSqliteFiles(query, signal),
    readSession: { kind: 'startup_one_shot' },
  }
  const arms = createSqlLogArms(exec, input.stateDir)
  /** The target's facts, shared by concurrent reads (a failed discovery is retried by the next one). */
  const resolveFacts = sharedWork(signal => input.facts(exec, signal))
  /** The resolved facts and the sanitizer over them plus the run's secrets. */
  const resolve = async (
    runSources: RunLogSecretSources,
    signal: AbortSignal,
  ): Promise<{ facts: TargetLogFacts; sanitizer: LogSanitizerPort }> => {
    const facts = await resolveFacts(signal)
    sanitizer ??= createTargetLogSanitizer({
      ...runSources,
      dbConnections: () => facts.dbConnections,
      containerEnvValues: () => facts.containerEnvValues,
    })
    return { facts, sanitizer }
  }
  let sanitizer: LogSanitizerPort | null = null

  /** The newest `tail` lines of `container`, sanitized per line; one more is requested to report an older-line cut. */
  const containerLines = async (
    container: string,
    tail: number,
    channel: Channel,
    sanitize: LogLineSanitize,
    signal: AbortSignal,
  ): Promise<{ readonly lines: TimedLine[]; readonly truncated: boolean }> => {
    const driver = await exec.run(
      ['inspect', '--type', 'container', '--format', '{{.HostConfig.LogConfig.Type}}', container],
      signal,
    )
    if (driver.trim() === 'none') throw new TargetLogUnavailable('log_driver_none')
    const argv = ['logs', '--timestamps', '--tail', String(tail + 1), container]
    assertSandboxRuleArgv(argv, 'lab')
    const out = await engine.run(argv, signal, TARGET_LOG_READ_MAX_BYTES)
    const stream = createLogLineStream(sanitizeAfterStamp(sanitize), {
      headTruncated: out.truncated,
    })
    const lines = stampLines(channel, [...stream.push(out.bytes), ...stream.end(false)])
    return { lines: lines.slice(-tail), truncated: out.truncated || lines.length > tail }
  }

  const readMysql = async (
    log: ArmedSqlLog,
    sanitizer: LogSanitizerPort,
    tail: number,
    signal: AbortSignal,
  ): Promise<{ readonly lines: TimedLine[]; readonly truncated: boolean }> => {
    const rows = Math.min(tail, TARGET_SQL_LOG_MAX_ROWS)
    const sinceSec = (Number(log.armedAtNs / NS_PER_MS) / 1000).toFixed(3)
    const sql =
      'SELECT t.us, t.arg FROM (SELECT CAST(ROUND(UNIX_TIMESTAMP(event_time) * 1000000) AS UNSIGNED) AS us, ' +
      `HEX(argument) AS arg FROM mysql.general_log WHERE command_type IN ('Query', 'Execute') ` +
      `AND event_time >= FROM_UNIXTIME(${sinceSec}) ORDER BY event_time DESC LIMIT ${rows + 1}) t ORDER BY t.us`
    const argv = await unloggedArgv(exec, log.conn, sql, signal)
    assertSandboxRuleArgv(argv, 'lab')
    const out = await engine.run(argv, signal, TARGET_LOG_READ_MAX_BYTES)
    const records = out.bytes
      .toString('utf8')
      .split('\n')
      .filter(r => r.length > 0)
    // A cut head may split a row; the extra fetched row tells a full window from an exact one.
    const whole = out.truncated ? records.slice(1) : records
    const kept = whole.slice(Math.max(0, whole.length - rows))
    const lines = kept.map(record => {
      const [us, hex] = record.split('\t')
      if (us === undefined || hex === undefined || [...us].some(ch => ch < '0' || ch > '9'))
        throw new Error('mysql.general_log: malformed row')
      const ns = BigInt(us) * 1000n
      const at = new Date(Number(ns / NS_PER_MS)).toISOString()
      const statement = Buffer.from(hex, 'hex').toString('utf8')
      return {
        channel: 'sql' as const,
        ns,
        text: `${at} ${sanitizer.sanitizeSqlStatement(statement)}`,
      }
    })
    return { lines, truncated: out.truncated || whole.length > rows }
  }

  const readSql = async (
    conns: readonly DbConnection[],
    sanitizer: LogSanitizerPort,
    tail: number,
    signal: AbortSignal,
  ): Promise<SqlStatus> => {
    const servers = [
      ...new Map(
        conns.flatMap(c => (c.engine === 'sqlite' ? [] : [[c.container, c] as const])),
      ).values(),
    ]
    if (servers.length === 0)
      return {
        status: 'unavailable',
        reason: conns.length > 0 ? 'sqlite_no_server_query_log' : 'no_lab_db_connection',
      }
    let status: 'live' | 'armed_now' = 'live'
    const lines: TimedLine[] = []
    let truncated = false
    for (const conn of servers) {
      const fresh = !arms.isArmed(conn)
      const outcome = await arms.arm(conn, signal)
      if (outcome.kind === 'unavailable') return { status: 'unavailable', reason: outcome.reason }
      if (fresh) status = 'armed_now'
      const { log } = outcome
      const read =
        conn.engine === 'postgres'
          ? await containerLines(conn.container, tail, 'sql', sqlLineSanitize(sanitizer), signal)
          : await readMysql(log, sanitizer, tail, signal)
      lines.push(...read.lines.filter(l => l.ns >= log.armedAtNs))
      truncated ||= read.truncated
    }
    return { status, lines, truncated }
  }

  const read = async (
    query: TargetLogQuery,
    signal?: AbortSignal,
  ): Promise<TargetLogReadResult> => {
    const source = query.source ?? 'server'
    if (secrets === undefined) return { available: false, source, reason: 'sanitizer_unavailable' }
    const timeout = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
    const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
    try {
      const cursor = decodeCursor(query.cursor)
      const tail = positiveTail(query.tail)
      const { facts, sanitizer } = await resolve(secrets, sig)
      const lines: TimedLine[] = []
      let truncated = false
      if (source !== 'sql') {
        const server = await containerLines(
          facts.serverContainer,
          tail,
          'server',
          serverLineSanitize(sanitizer),
          sig,
        )
        lines.push(...server.lines)
        truncated ||= server.truncated
      }
      let sql: SqlStatus | null = null
      if (source !== 'server') {
        try {
          sql = await readSql(facts.dbConnections, sanitizer, tail, sig)
        } catch (err) {
          signal?.throwIfAborted()
          if (source === 'sql') throw err
          sql = { status: 'unavailable', reason: sqlFailureReason(err, timeout.aborted) }
        }
        if (sql.status === 'unavailable' && source === 'sql')
          return {
            available: false,
            source,
            reason: 'sql_log_unavailable',
            sqlUnavailableReason: sql.reason,
          }
        if (sql.status !== 'unavailable') {
          lines.push(...sql.lines)
          truncated ||= sql.truncated
        }
      }
      return assemble({ source, query, cursor, lines, truncated, sql })
    } catch (err) {
      signal?.throwIfAborted()
      if (err instanceof TargetLogUnavailable)
        return { available: false, source, reason: err.reason }
      return { available: false, source, reason: timeout.aborted ? 'read_timeout' : 'read_error' }
    }
  }

  return { read, dispose: arms.dispose }
}
