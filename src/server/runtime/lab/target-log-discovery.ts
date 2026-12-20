/**
 * Live lab log context (`layer: runtime`): the ONE binding of a run's target log reader to the RUNNING lab, whose
 * facts are discovered from the container engine before any line leaves (never hardcoded empty, never guessed):
 *   - `discoverTargetLogFacts` (`target-log-reader.ts`): the server container, an attached compose project's DB logins
 *     (`labDbConnections`) and the env values of every lab / DB container;
 *   - plus, for a lab this runner booted (no compose project), the server-engine logins its own containers declare
 *     through the official-image env contract (`serverConnection`), so its SQL channel arms and its DB passwords
 *     (including `_FILE` secrets) are redaction needles too.
 * Both `LabRunner.targetLogReaderFor` and a run with no LabRunner in its process (a warm-farm arena target attached by
 * its loopback origin) bind through `bindTargetLogReader`.
 */
import type { TargetLogReaderPort } from '../../core/ports/kovo-scan-runtime-logs.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { inspectContainerMeta, serverConnection, type ContainerMeta } from './lab-db-anchor.ts'
import {
  createTargetLogReader,
  discoverTargetLogFacts,
  type RunLogSecretSources,
  type TargetLogEngine,
  type TargetLogFacts,
  type TargetLogTarget,
} from './target-log-reader.ts'

/** The official-image server engine a container's env namespace declares (`POSTGRES_*` / `MARIADB_*` / `MYSQL_*`). */
function imageEngine(meta: ContainerMeta): 'postgres' | 'mysql' | 'mariadb' | null {
  const keys = [...meta.env.keys()]
  const has = (prefix: string): boolean => keys.some(k => k.startsWith(prefix))
  return has('POSTGRES_') ? 'postgres' : has('MARIADB_') ? 'mariadb' : has('MYSQL_') ? 'mysql' : null
}

/** The server-engine logins a booted lab's own containers declare (a `_FILE` refusal or no login names no DB). */
async function labContainerDbConnections(
  exec: DbPlantExecutor,
  containers: readonly string[],
  signal: AbortSignal,
): Promise<DbConnection[]> {
  const conns: DbConnection[] = []
  for (const container of new Set(containers)) {
    const meta = await inspectContainerMeta(exec, container, signal)
    const engine = meta === null ? null : imageEngine(meta)
    if (meta === null || engine === null) continue
    const server = await serverConnection(meta, engine, exec, signal)
    if (server.kind === 'connection') conns.push(server.conn)
  }
  return conns
}

/**
 * The live log context of `target` (module doc). Fail closed like `discoverTargetLogFacts`: an engine that cannot
 * answer throws, so the reader withholds every line rather than redact with fewer needles.
 */
export async function resolveLiveLabLogContext(
  exec: DbPlantExecutor,
  target: TargetLogTarget,
  signal: AbortSignal,
): Promise<TargetLogFacts> {
  const facts = await discoverTargetLogFacts(exec, target, signal)
  if (target.kind !== 'lab') return facts
  const labLogins = await labContainerDbConnections(exec, target.containers, signal)
  return { ...facts, dbConnections: [...facts.dbConnections, ...labLogins] }
}

/** The run's sanitized target log reader of `target`, its facts resolved live before the first read. */
export function bindTargetLogReader(input: {
  readonly secrets: RunLogSecretSources | undefined
  readonly target: TargetLogTarget
  readonly engine: TargetLogEngine
}): TargetLogReaderPort {
  const { secrets, target, engine } = input
  return createTargetLogReader({
    secrets,
    facts: (exec, signal) => resolveLiveLabLogContext(exec, target, signal),
    engine,
  })
}
