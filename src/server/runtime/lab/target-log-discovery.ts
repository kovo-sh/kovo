/**
 * Live lab log context (`layer: runtime`): what a target log read must know about the RUNNING lab, discovered from
 * the container engine at read time (never hardcoded empty, never guessed):
 *   - the server container whose stdout / stderr is the `server` channel;
 *   - the lab DB logins the `sql` channel arms (Postgres / MySQL / MariaDB): an attached compose project through the
 *     ONE lab discovery path (`labDbConnections`), a lab this runner booted through its own containers' official-image
 *     login contract (`serverConnection`);
 *   - every env value of the server and DB containers, which the log-only sanitizer redacts (only values passing
 *     `isAcceptableSecretNeedle` become needles) next to every discovered DB password.
 * `bindLabTargetLogReader` is the ONE binding of a run's target log reader: the context is resolved before every read
 * and the sanitizer reads the SAME resolved context, so no line is ever sanitized without the lab's own secrets (an
 * unresolved context makes the sanitizer fail closed to `[redacted:sanitizer_error]`).
 */
import ipaddr from 'ipaddr.js'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { inspectContainerMeta, serverConnection, type ContainerMeta } from './lab-db-anchor.ts'
import { composeProjectLabels, labDbConnections } from './lab-db-plant-startup.ts'
import { createTargetLogSanitizer, type TargetLogSecretSources } from './log-sanitizer.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import {
  createLoopbackLogRing,
  createTargetLogReader,
  engineExecutor,
  type TargetLogEngine,
  type TargetLogReaderPort,
} from './target-log-reader.ts'

/** The live lab facts of one target log read. */
export interface ResolvedLabLogContext {
  readonly serverContainer: string
  readonly dbConnections: readonly DbConnection[]
  readonly containerEnvValues: readonly string[]
}

export type LabLogContextResolution =
  | ({ readonly kind: 'resolved' } & ResolvedLabLogContext)
  | { readonly kind: 'unresolved'; readonly detail: string }

/**
 * Where a run's target lives. `lab`: a lab this runner booted (its supervised container ids, read at call time: a
 * restart swaps them). `attach`: the running compose project publishing a loopback origin.
 */
export type LabLogScope =
  | {
      readonly kind: 'lab'
      readonly serverContainer: string
      readonly containerIds: () => readonly string[]
    }
  | { readonly kind: 'attach'; readonly origin: string }

/** The session secrets a run hands its reader; the lab's own secrets come from the live context. */
export type TargetLogSessionSecrets = Pick<
  TargetLogSecretSources,
  'runSecrets' | 'brokerSecrets' | 'canaryValues'
>

const run = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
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

/** True when `origin` is a URL whose host is a loopback literal (the only origins a lab attach may resolve). */
export function isLoopbackOrigin(origin: string): boolean {
  try {
    return isLoopbackLiteral(new URL(origin).hostname)
  } catch {
    return false
  }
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
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return { kind: 'unresolved', detail: 'origin is not a URL' }
  }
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
  for (const line of (await run(exec, ['inspect', '--format', format, ...ids], signal)).split(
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

// ------------------------------------------------------------------------------------------------ discovery

/** The official-image server engine a container's env namespace declares (`POSTGRES_*` / `MARIADB_*` / `MYSQL_*`). */
function imageEngine(meta: ContainerMeta): 'postgres' | 'mysql' | 'mariadb' | null {
  const keys = [...meta.env.keys()]
  const has = (prefix: string): boolean => keys.some(k => k.startsWith(prefix))
  return has('POSTGRES_') ? 'postgres' : has('MARIADB_') ? 'mariadb' : has('MYSQL_') ? 'mysql' : null
}

/** The server-engine logins of a booted lab's own containers (a `_FILE` refusal or no login names no DB). */
async function labContainerDbConnections(
  exec: DbPlantExecutor,
  metas: readonly ContainerMeta[],
  signal: AbortSignal,
): Promise<DbConnection[]> {
  const conns: DbConnection[] = []
  for (const meta of metas) {
    const engine = imageEngine(meta)
    if (engine === null) continue
    const server = await serverConnection(meta, engine, exec, signal)
    if (server.kind === 'connection') conns.push(server.conn)
  }
  return conns
}

async function inspectAll(
  exec: DbPlantExecutor,
  ids: Iterable<string>,
  signal: AbortSignal,
): Promise<ContainerMeta[]> {
  const metas: ContainerMeta[] = []
  for (const id of new Set(ids)) {
    const meta = await inspectContainerMeta(exec, id, signal)
    if (meta !== null) metas.push(meta)
  }
  return metas
}

const envValuesOf = (metas: readonly ContainerMeta[]): string[] =>
  metas.flatMap(m => [...m.env.values()])

/**
 * Discover the live log context of `scope` (module doc). An attach origin no single loopback container publishes is
 * `unresolved`; an engine failure (including a compose DB discovery the engine could not answer) throws, so the read
 * fails closed (`read_error`), never with the lab's secrets unregistered.
 */
export async function resolveLiveLabLogContext(
  exec: DbPlantExecutor,
  scope: LabLogScope,
  signal: AbortSignal,
): Promise<LabLogContextResolution> {
  switch (scope.kind) {
    case 'lab': {
      const metas = await inspectAll(exec, [scope.serverContainer, ...scope.containerIds()], signal)
      return {
        kind: 'resolved',
        serverContainer: scope.serverContainer,
        dbConnections: await labContainerDbConnections(exec, metas, signal),
        containerEnvValues: envValuesOf(metas),
      }
    }
    case 'attach': {
      const attached = await resolveAttachContainersByOrigin(exec, scope.origin, signal)
      if (attached.kind === 'unresolved') return attached
      let dbConnections: readonly DbConnection[] = []
      if (attached.project !== null) {
        const project = attached.project
        const found = await labDbConnections(exec, { kind: 'compose_project', project, runtime: 'podman' }, signal)
        if (found.kind === 'skipped')
          throw new Error(`lab DB discovery skipped (${found.reason}): ${found.detail}`)
        dbConnections = found.conns
      }
      const containers = [attached.server, ...dbConnections.map(c => c.container)]
      return {
        kind: 'resolved',
        serverContainer: attached.server,
        dbConnections,
        containerEnvValues: envValuesOf(await inspectAll(exec, containers, signal)),
      }
    }
    default:
      return assertNever(scope)
  }
}

// ------------------------------------------------------------------------------------------------ binding

/**
 * The context of one reader: resolved before each read and reused while the scope's key holds (a lab's container id
 * set, an attach origin); an `unresolved` or failed discovery is never cached (the target may come up later).
 */
function createLiveLabLogContext(
  exec: DbPlantExecutor,
  scope: LabLogScope,
): {
  readonly resolve: (signal: AbortSignal) => Promise<LabLogContextResolution>
  readonly current: () => ResolvedLabLogContext
} {
  const keyOf = (): string =>
    scope.kind === 'lab' ? scope.containerIds().join('\n') : scope.origin
  let cached: { readonly key: string; readonly value: ResolvedLabLogContext } | null = null
  return {
    resolve: async signal => {
      const key = keyOf()
      if (cached?.key === key) return { kind: 'resolved', ...cached.value }
      const resolved = await resolveLiveLabLogContext(exec, scope, signal)
      if (resolved.kind === 'resolved') cached = { key, value: resolved }
      return resolved
    },
    current: () => {
      if (cached === null) throw new Error('lab log context is not resolved')
      return cached.value
    },
  }
}

/**
 * The run's sanitized target log reader over `scope` (`null`: nothing to attach, the zero-Docker loopback ring). Its
 * log-only sanitizer redacts the session `secrets` plus the live context's DB passwords and container env values.
 */
export function bindLabTargetLogReader(input: {
  readonly secrets: TargetLogSessionSecrets
  readonly scope: LabLogScope | null
  readonly engine: TargetLogEngine
}): TargetLogReaderPort {
  const { secrets, scope, engine } = input
  if (scope === null)
    return createLoopbackLogRing(
      createTargetLogSanitizer({ ...secrets, dbConnections: () => [], containerEnvValues: () => [] }),
    )
  const context = createLiveLabLogContext(engineExecutor(engine), scope)
  const sanitizer = createTargetLogSanitizer({
    ...secrets,
    dbConnections: () => context.current().dbConnections,
    containerEnvValues: () => context.current().containerEnvValues,
  })
  return createTargetLogReader({ sanitizer, scope: context.resolve, engine })
}

function assertNever(value: never): never {
  throw new Error(`Unhandled lab log scope ${JSON.stringify(value)}`)
}
