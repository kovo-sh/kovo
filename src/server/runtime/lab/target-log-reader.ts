/**
 * Universal target log reader (`layer: runtime`): the ONE host path from a lab target's server stdout / stderr and its
 * database query log to a caller, always through the log-only sanitizer (`log-sanitizer.ts`). Engine primitives only,
 * every argv admitted by SANDBOX-RULE (role `lab`), no framework or app knowledge:
 *   - server: `docker logs --timestamps --tail <n> <ctr>` through a bounded tail-keep ring, host-side RFC 3339
 *     filtering (`sinceEpochMs` / cursor) and a case-insensitive literal `grep` matched on the SANITIZED line (so a
 *     grep can never probe a redacted value); a `none` log driver is the typed `log_driver_none`;
 *   - secrets: before any line leaves, the reader resolves the target's facts (`discoverTargetLogFacts`): its server
 *     container, its compose project's DB logins (`labDbConnections`) and the env values of every lab / DB container
 *     (`labContainerEnvValues`); its sanitizer registers them beside the run's own secrets. A fact the engine cannot
 *     answer withholds every line (`read_error`), never a weaker redaction;
 *   - SQL: those lab DB logins upgraded to admin (`resolveAdminDbConnection`) arm the engine's
 *     own statement log on the first SQL read and restore it on `dispose()`:
 *       Postgres `ALTER SYSTEM SET log_statement = 'all'` + `pg_reload_conf()` (two execs), read from the DB
 *       container's stderr; Kovo's own sessions run `PGAPPNAME=kovo` with `log_statement = 'none'`;
 *       MySQL / MariaDB `SET GLOBAL log_output = 'TABLE'` + `general_log = ON` (prior values saved), read from
 *       `mysql.general_log` under `sql_log_off = 1` (Kovo's reads are never logged), restored and truncated on dispose;
 *       SQLite has no server query log (`sqlite_no_server_query_log`).
 *     The restore owed is recorded BEFORE the arm statement runs (write-ahead), so a half-armed engine is restored too.
 * Fail closed: no sanitizer is `sanitizer_unavailable`, no resolvable target `no_lab_target`, a timed-out engine call
 * `read_timeout`, any other engine failure `read_error`; a caller abort propagates.
 */
import ipaddr from 'ipaddr.js'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import type {
  LogSanitizerPort,
  TargetLogCursor,
  TargetLogQuery,
  TargetLogReaderPort,
  TargetLogReadResult,
  TargetLogSource,
  TargetLogUnavailableReason,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import {
  TARGET_LOG_INLINE_MAX_BYTES,
  TARGET_LOG_INLINE_MAX_LINES,
  TARGET_LOG_READ_TIMEOUT_MS,
  TARGET_LOG_SPILL_MAX_BYTES,
  TARGET_SQL_LOG_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import { runEngineArgvTail, type EngineArgvTail } from './container-engine-runner.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { resolveMysqlFamilyBin } from './lab-db-mysql-client.ts'
import { resolveAdminDbConnection } from './lab-db-anchor.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { composeProjectLabels, labDbConnections } from './lab-db-plant-startup.ts'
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

export type { TargetLogReaderPort }

/** Runs one admitted lab argv keeping the newest `maxBytes` of output (`logs` merges the container's stderr). */
export interface TargetLogEngine {
  run(argv: readonly string[], signal: AbortSignal, maxBytes: number): Promise<EngineArgvTail>
}

/** The live engine binding: `runEngineArgvTail` under the `lab` role. */
export function labTargetLogEngine(env: NodeJS.ProcessEnv): TargetLogEngine {
  return { run: (argv, signal, maxBytes) => runEngineArgvTail(argv, signal, 'lab', env, maxBytes) }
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
  | { readonly status: 'unavailable'; readonly reason: string }

const NS_PER_MS = 1_000_000n

class TargetLogUnavailable extends Error {
  readonly reason: TargetLogUnavailableReason

  constructor(reason: TargetLogUnavailableReason) {
    super(`target log unavailable: ${reason}`)
    this.reason = reason
  }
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
    : TARGET_LOG_INLINE_MAX_LINES
}

/** The newest lines within the inline line / byte bounds. */
function inlineWindow(lines: readonly string[]): readonly string[] {
  const out: string[] = []
  let bytes = 0
  for (let i = lines.length - 1; i >= 0 && out.length < TARGET_LOG_INLINE_MAX_LINES; i -= 1) {
    bytes += Buffer.byteLength(lines[i]!, 'utf8') + 1
    if (bytes > TARGET_LOG_INLINE_MAX_BYTES) break
    out.push(lines[i]!)
  }
  return out.reverse()
}

/** The newest `TARGET_LOG_SPILL_MAX_BYTES` of `lines`, whole lines only. */
function spillOf(lines: readonly string[]): { readonly text: string; readonly cut: boolean } {
  const kept: string[] = []
  let bytes = 0
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    bytes += Buffer.byteLength(lines[i]!, 'utf8') + 1
    if (bytes > TARGET_LOG_SPILL_MAX_BYTES) return { text: kept.reverse().join('\n'), cut: true }
    kept.push(lines[i]!)
  }
  return { text: kept.reverse().join('\n'), cut: false }
}

export interface AssembleInput {
  readonly source: TargetLogSource
  readonly query: TargetLogQuery
  readonly cursor: CursorState
  readonly lines: readonly TimedLine[]
  readonly truncated: boolean
  readonly sql: SqlStatus | null
}

/** Since / cursor / grep filtering, time-ordered merge, inline window and spill: shared by every reader. */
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
  const texts = requested.map(l => l.text)
  const lines = inlineWindow(texts)
  const maxOf = (channel: Channel, prev: bigint | null): bigint | null =>
    filtered.reduce<bigint | null>(
      (m, l) => (l.channel === channel && (m === null || l.ns > m) ? l.ns : m),
      prev,
    )
  const next = encodeCursor({
    server: maxOf('server', cursor.server),
    sql: maxOf('sql', cursor.sql),
  })
  const dropped = lines.length < texts.length || requested.length < filtered.length
  const spill = dropped ? spillOf(texts) : null
  const sqlFields =
    input.sql === null
      ? {}
      : input.sql.status === 'unavailable'
        ? { sqlStatus: 'unavailable' as const, sqlUnavailableReason: input.sql.reason }
        : { sqlStatus: input.sql.status }
  return {
    available: true,
    source: input.source,
    lines,
    cursor: next,
    truncated: input.truncated || dropped || spill?.cut === true,
    ...(spill === null ? {} : { spillBytes: spill.text }),
    ...sqlFields,
  }
}

// ------------------------------------------------------------------------------------------------ attach resolver

/** A published-port `HostIp` the host's loopback reaches: unset, the unspecified address, or a loopback address. */
function bindReachesLoopback(hostIp: string): boolean {
  if (hostIp === '' || isLoopbackLiteral(hostIp)) return true
  return ipaddr.isValid(hostIp) && ipaddr.process(hostIp).range() === 'unspecified'
}

export type AttachResolution =
  | { readonly kind: 'resolved'; readonly server: string; readonly project: string | null }
  | { readonly kind: 'unresolved'; readonly detail: string }

const run = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

/**
 * The ONE running container publishing a loopback `origin`'s port, and its compose project (`com.docker.compose.project`
 * or podman's `io.podman.compose.project`). Podman-safe: lists every running container and matches the published
 * port bindings host-side (`inspect`), never through an engine `ps --filter publish=` that a compat API may ignore.
 * No holder, several holders, or a holder in several projects is `unresolved` (fail closed, never guessed).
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
  const port = url.port || (url.protocol === 'https:' ? '443' : '80')
  const ids = (await run(exec, ['ps', '-q', '--no-trunc'], signal))
    .split('\n')
    .map(id => id.trim())
    .filter(id => id.length > 0)
  if (ids.length === 0) return { kind: 'unresolved', detail: 'no running container' }
  const format = '[{{json .Id}},{{json .NetworkSettings.Ports}},{{json .Config.Labels}}]'
  const holders: { readonly id: string; readonly labels: Record<string, unknown> }[] = []
  for (const line of (await run(exec, ['inspect', '--type', 'container', '--format', format, ...ids], signal)).split(
    '\n',
  )) {
    if (line.trim().length === 0) continue
    const [id, ports, labels] = JSON.parse(line) as [unknown, unknown, unknown]
    if (typeof id !== 'string')
      throw new Error('container engine: an inspected container has no Id')
    const bindings = Object.values((ports ?? {}) as Record<string, unknown>).flatMap(b =>
      Array.isArray(b) ? (b as { HostIp?: unknown; HostPort?: unknown }[]) : [],
    )
    if (bindings.some(b => b.HostPort === port && bindReachesLoopback(String(b.HostIp ?? ''))))
      holders.push({ id, labels: (labels ?? {}) as Record<string, unknown> })
  }
  if (holders.length !== 1)
    return {
      kind: 'unresolved',
      detail: `${holders.length} running containers publish port ${port}`,
    }
  const holder = holders[0]!
  const projects = new Set(
    composeProjectLabels('podman')
      .map(label => holder.labels[label])
      .filter((v): v is string => typeof v === 'string' && v.length > 0),
  )
  if (projects.size > 1)
    return { kind: 'unresolved', detail: 'the port holder names several compose projects' }
  return { kind: 'resolved', server: holder.id, project: [...projects][0] ?? null }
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

// ------------------------------------------------------------------------------------------------ SQL query logs

type ServerConn = Extract<DbConnection, { readonly engine: 'postgres' | 'mysql' | 'mariadb' }>
type MysqlConn = ServerConn & { readonly engine: 'mysql' | 'mariadb' }

/** What `dispose()` owes one DB container (recorded before its arm statement runs). */
type ArmedSqlLog =
  | { readonly kind: 'postgres'; readonly conn: ServerConn; readonly armedAtNs: bigint }
  | {
      readonly kind: 'mysql'
      readonly conn: MysqlConn
      readonly armedAtNs: bigint
      readonly priorGeneralLog: '0' | '1'
      readonly priorLogOutput: string
    }

function authEnv(conn: ServerConn, envName: string): string[] {
  return conn.auth.kind === 'password_env' ? ['--env', `${envName}=${conn.auth.password}`] : []
}

/** `psql` running each of `commands` in order; the first silences this session's statement log. */
function psqlArgv(conn: ServerConn, ...commands: string[]): string[] {
  return [
    'exec',
    ...authEnv(conn, 'PGPASSWORD'),
    '--env',
    'PGAPPNAME=kovo',
    conn.container,
    'psql',
    '--no-psqlrc',
    '--quiet',
    '--tuples-only',
    '--no-align',
    '--set=ON_ERROR_STOP=1',
    `--username=${conn.user}`,
    `--dbname=${conn.database}`,
    "--command=SET log_statement = 'none'",
    ...commands.map(c => `--command=${c}`),
  ]
}

/**
 * The MySQL / MariaDB client (`resolveMysqlFamilyBin`: the binary the container ships) running `sql` with this session's
 * general log off (Kovo's own reads never log).
 */
async function mysqlArgv(
  exec: DbPlantExecutor,
  conn: MysqlConn,
  sql: string,
  signal: AbortSignal,
): Promise<string[]> {
  return [
    'exec',
    ...authEnv(conn, 'MYSQL_PWD'),
    conn.container,
    await resolveMysqlFamilyBin(exec, conn.container, conn.engine, 'client', signal),
    '--batch',
    '--raw',
    '--skip-column-names',
    `--user=${conn.user}`,
    `--database=${conn.database}`,
    `--execute=SET SESSION sql_log_off = 1; ${sql}`,
  ]
}

/** `log_output` is a comma list of `FILE` / `TABLE` / `NONE` (its grammar; anything else refuses the arm). */
function isLogOutputValue(value: string): boolean {
  return value.split(',').every(t => t === 'FILE' || t === 'TABLE' || t === 'NONE')
}

// ------------------------------------------------------------------------------------------------ reader

/**
 * The sanitized, bounded server / SQL log reader of one lab target (module doc). Reads never mutate app state beyond
 * the engine's own query-log settings, which `dispose()` restores (idempotent; every restore is attempted, failures
 * surface as one `AggregateError`).
 */
export function createTargetLogReader(input: TargetLogReaderInput): TargetLogReaderPort {
  const { engine, secrets } = input
  const armed = new Map<string, ArmedSqlLog>()
  /** DB containers whose arm statement failed: their SQL channel stays unavailable (a restore may still be owed). */
  const failedArms = new Set<string>()
  const exec: DbPlantExecutor = {
    run: async (argv, signal) => {
      const out = await engine.run(argv, signal, TARGET_LOG_SPILL_MAX_BYTES)
      if (out.truncated) throw new Error(`engine output past ${TARGET_LOG_SPILL_MAX_BYTES} bytes`)
      return out.bytes.toString('utf8')
    },
  }
  /** The resolved facts and the sanitizer over them plus the run's secrets; a failed resolution is retried. */
  let resolved: Promise<{ facts: TargetLogFacts; sanitizer: LogSanitizerPort }> | null = null
  const resolve = async (
    runSources: RunLogSecretSources,
    signal: AbortSignal,
  ): Promise<{ facts: TargetLogFacts; sanitizer: LogSanitizerPort }> => {
    resolved ??= input.facts(exec, signal).then(facts => ({
      facts,
      sanitizer: createTargetLogSanitizer({
        ...runSources,
        dbConnections: () => facts.dbConnections,
        containerEnvValues: () => facts.containerEnvValues,
      }),
    }))
    try {
      return await resolved
    } catch (err) {
      resolved = null
      throw err
    }
  }

  /** `logs --timestamps --tail <n>` of `container`, sanitized per line through `sanitize`. */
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
    const argv = ['logs', '--timestamps', '--tail', String(tail), container]
    assertSandboxRuleArgv(argv, 'lab')
    const out = await engine.run(argv, signal, TARGET_LOG_SPILL_MAX_BYTES)
    const stream = createLogLineStream(sanitize, { headTruncated: out.truncated })
    return {
      lines: stampLines(channel, [...stream.push(out.bytes), ...stream.end(false)]),
      truncated: out.truncated,
    }
  }

  /** Runs `arm`; a failed arm statement leaves its write-ahead restore in place and the channel unavailable. */
  const guardedArm = async (
    container: string,
    signal: AbortSignal,
    arm: () => Promise<SqlStatus | null>,
  ): Promise<SqlStatus | null> => {
    try {
      return await arm()
    } catch (err) {
      signal.throwIfAborted()
      if (!armed.has(container)) throw err
      failedArms.add(container)
      return { status: 'unavailable', reason: 'query_log_arm_failed' }
    }
  }

  const armPostgres = async (conn: ServerConn, signal: AbortSignal): Promise<SqlStatus | null> => {
    const shown = (await run(exec, psqlArgv(conn, 'SHOW logging_collector'), signal))
      .trim()
      .split('\n')
    if (shown.at(-1)?.trim() !== 'off')
      return { status: 'unavailable', reason: 'postgres_logging_collector_on' }
    armed.set(conn.container, { kind: 'postgres', conn, armedAtNs: BigInt(Date.now()) * NS_PER_MS })
    await run(exec, psqlArgv(conn, "ALTER SYSTEM SET log_statement = 'all'"), signal)
    await run(exec, psqlArgv(conn, 'SELECT pg_reload_conf()'), signal)
    return null
  }

  const armMysql = async (conn: MysqlConn, signal: AbortSignal): Promise<SqlStatus | null> => {
    const prior = (
      await run(
        exec,
        await mysqlArgv(exec, conn, 'SELECT @@GLOBAL.general_log, @@GLOBAL.log_output', signal),
        signal,
      )
    )
      .trim()
      .split('\t')
    const [generalLog, logOutput] = prior
    if (
      (generalLog !== '0' && generalLog !== '1') ||
      logOutput === undefined ||
      !isLogOutputValue(logOutput)
    )
      return { status: 'unavailable', reason: 'mysql_log_settings_unreadable' }
    armed.set(conn.container, {
      kind: 'mysql',
      conn,
      armedAtNs: BigInt(Date.now()) * NS_PER_MS,
      priorGeneralLog: generalLog,
      priorLogOutput: logOutput,
    })
    await run(
      exec,
      await mysqlArgv(
        exec,
        conn,
        "SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 'ON'",
        signal,
      ),
      signal,
    )
    return null
  }

  const readMysql = async (
    log: Extract<ArmedSqlLog, { kind: 'mysql' }>,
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
    const argv = await mysqlArgv(exec, log.conn, sql, signal)
    assertSandboxRuleArgv(argv, 'lab')
    const out = await engine.run(argv, signal, TARGET_LOG_SPILL_MAX_BYTES)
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
      if (failedArms.has(conn.container))
        return { status: 'unavailable', reason: 'query_log_arm_failed' }
      if (!armed.has(conn.container)) {
        const admin = await resolveAdminDbConnection(conn, exec, signal)
        if (admin.kind === 'refused')
          return { status: 'unavailable', reason: 'db_admin_login_refused' }
        const adminConn = admin.conn
        const refusal = await guardedArm(conn.container, signal, () =>
          adminConn.engine === 'postgres'
            ? armPostgres(adminConn, signal)
            : armMysql({ ...adminConn, engine: adminConn.engine }, signal),
        )
        if (refusal !== null) return refusal
        status = 'armed_now'
      }
      const log = armed.get(conn.container)!
      const read =
        log.kind === 'postgres'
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
        sql = await readSql(facts.dbConnections, sanitizer, tail, sig)
        if (sql.status === 'unavailable' && source === 'sql')
          return { available: false, source, reason: 'sql_log_unavailable' }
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

  const dispose = async (): Promise<void> => {
    const failures: unknown[] = []
    for (const [container, log] of [...armed]) {
      const signal = AbortSignal.timeout(TARGET_LOG_READ_TIMEOUT_MS)
      try {
        if (log.kind === 'postgres') {
          await run(exec, psqlArgv(log.conn, 'ALTER SYSTEM RESET log_statement'), signal)
          await run(exec, psqlArgv(log.conn, 'SELECT pg_reload_conf()'), signal)
        } else {
          const restore =
            `SET GLOBAL general_log = ${log.priorGeneralLog}; ` +
            `SET GLOBAL log_output = '${log.priorLogOutput}'; TRUNCATE TABLE mysql.general_log`
          await run(exec, await mysqlArgv(exec, log.conn, restore, signal), signal)
        }
        armed.delete(container)
        failedArms.delete(container)
      } catch (err) {
        failures.push(err)
      }
    }
    if (failures.length > 0)
      throw new AggregateError(
        failures,
        `target log reader: ${failures.length} DB query-log restore(s) failed`,
      )
  }

  return { read, dispose }
}
