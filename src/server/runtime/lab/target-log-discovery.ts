/**
 * Live lab log context (`layer: runtime`): the ONE binding of a run's target log reader to the RUNNING lab, whose
 * facts are discovered from the container engine before any line leaves (never hardcoded empty, never guessed):
 *   - `discoverTargetLogFacts` (`target-log-reader.ts`): the server container, an attached compose project's DB logins
 *     (`labDbConnections`) and the env values of every lab / DB container;
 *   - plus, for a lab this runner booted (no compose project), the server-engine logins its own containers declare
 *     through the official-image env contract (`serverConnection`), so its SQL channel arms and its DB passwords
 *     (including `_FILE` secrets) are redaction needles too.
 * It is the `facts` of every live reader: `LabRunner.targetLogReaderFor` and, with no LabRunner in the process (a
 * warm-farm arena target attached by its loopback origin), `sessionTargetLogs`.
 */
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { declaredServerEngine, inspectContainerMeta, serverConnection } from './lab-db-anchor.ts'
import {
  discoverTargetLogFacts,
  type TargetLogFacts,
  type TargetLogTarget,
} from './target-log-reader.ts'

/** The server-engine logins a booted lab's own containers declare (a `_FILE` refusal or no login names no DB). */
async function labContainerDbConnections(
  exec: DbPlantExecutor,
  containers: readonly string[],
  signal: AbortSignal,
): Promise<DbConnection[]> {
  const conns: DbConnection[] = []
  for (const container of new Set(containers)) {
    const read = await inspectContainerMeta(exec, container, signal)
    // Its DB passwords are redaction needles: without its env the reader withholds every line.
    if (read.kind === 'unreadable') throw new Error(`lab log facts: ${read.detail}`)
    const { meta } = read
    const engine = declaredServerEngine(meta.env)
    if (engine === null) continue
    const server = await serverConnection(meta, engine, exec, signal)
    if (server.kind === 'connection' || server.kind === 'catalog_login') conns.push(server.conn)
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
