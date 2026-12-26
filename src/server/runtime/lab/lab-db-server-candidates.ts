/**
 * Introspect-first verification of the lab's DB candidates (`layer: runtime`, `lab-db-anchor.ts` sibling). An env that
 * declares a server engine names a candidate only: a web container configured with `POSTGRES_HOST=db` declares the same
 * keys as the server it dials. A candidate is a database once its own catalog answers ({@link introspectCandidate}).
 *
 * {@link surveyDbCandidates} leaves out a server-engine candidate that did not answer only when its container is
 * attested to be no DB server: it ships no server binary on its `PATH` (so one still starting is never left out) and
 * its complete process list, read last, runs none. Anything unread keeps the candidate `skipped`, so callers fail closed.
 */
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
  type DbSchemaGraph,
} from './db-plant.ts'
import { connKey, dbUnreachable, redactSecrets, type TransientLabDbGap } from './lab-db-anchor.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A candidate whose own catalog answered. */
export interface VerifiedDbCandidate {
  readonly kind: 'verified'
  readonly conn: DbConnection
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph
}

/**
 * One candidate after its catalog introspection. A failed one is always a transient gap (a server still starting
 * refuses exactly like one that never answers); its detail is scrubbed of the candidate's password.
 */
export type DbCandidate =
  | VerifiedDbCandidate
  | { readonly kind: 'skipped'; readonly conn: DbConnection; readonly gap: TransientLabDbGap }

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** `conn` verified by reading its catalog; only an abort throws. */
export async function introspectCandidate(
  conn: DbConnection,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<DbCandidate> {
  const plant = createDbPlant(conn, exec)
  try {
    return { kind: 'verified', conn, plant, graph: await plant.introspect(signal) }
  } catch (err) {
    signal.throwIfAborted()
    const detail = redactSecrets(`${conn.engine}: ${errText(err)}`, [conn])
    return { kind: 'skipped', conn, gap: dbUnreachable(detail) }
  }
}

/** Executable names of the PostgreSQL, MySQL and MariaDB servers, as the kernel reports them (`comm`). */
type DbServerProcess = 'postgres' | 'postmaster' | 'mysqld' | 'mariadbd'
const SERVER_PROCESSES: readonly DbServerProcess[] = [
  'postgres',
  'postmaster',
  'mysqld',
  'mariadbd',
]

/** The names of `/proc/<pid>/comm:<name>` lines; null when a line is anything else or PID 1 is not listed. */
function processNames(out: string): ReadonlySet<string> | null {
  const names = new Set<string>()
  let init = false
  for (const line of out.split('\n')) {
    if (line === '') continue
    const colon = line.indexOf(':')
    const [root, proc, pid = '', file, ...rest] = line.slice(0, colon).split('/')
    if (colon < 0 || root !== '' || proc !== 'proc' || file !== 'comm' || rest.length > 0)
      return null
    init ||= pid === '1'
    names.add(line.slice(colon + 1))
  }
  return init ? names : null
}

/** Whether `container` is attested to be no DB server (module doc); any unread process list is not. */
async function isNoDbServer(
  container: string,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<boolean> {
  const answer = async (command: readonly string[]): Promise<string | null> => {
    const argv = ['exec', container, ...command]
    assertSandboxRuleArgv(argv, 'lab')
    try {
      return await exec.run(argv, signal)
    } catch {
      // A missing binary or an unreadable list: `null` is read by the caller, an abort still propagates.
      signal.throwIfAborted()
      return null
    }
  }
  const shipped = await Promise.all(SERVER_PROCESSES.map(bin => answer([bin, '--version'])))
  if (shipped.some(version => version !== null)) return false
  const list = ['find', '/proc', '-mindepth', '2', '-maxdepth', '2', '-name', 'comm']
  const out = await answer([...list, '-exec', 'grep', '-H', '.', '{}', '+'])
  const names = out === null ? null : processNames(out)
  return names !== null && !SERVER_PROCESSES.some(name => names.has(name))
}

/**
 * Every distinct candidate of `conns` introspected, in order, without those of a container that is no DB server. One an
 * earlier survey verified (`known`, by `connKey`) is answered from it, never introspected again.
 */
export async function surveyDbCandidates(
  conns: readonly DbConnection[],
  exec: DbPlantExecutor,
  signal: AbortSignal,
  known: ReadonlyMap<string, VerifiedDbCandidate>,
): Promise<readonly DbCandidate[]> {
  const distinct = new Map<string, DbConnection>()
  for (const conn of conns) if (!distinct.has(connKey(conn))) distinct.set(connKey(conn), conn)
  const candidates = await Promise.all(
    [...distinct].map(([key, conn]) => known.get(key) ?? introspectCandidate(conn, exec, signal)),
  )
  const silent = new Set<string>()
  for (const { kind, conn } of candidates)
    if (kind === 'skipped' && conn.engine !== 'sqlite') silent.add(conn.container)
  // One answering database makes its container a server, whatever its other databases say.
  for (const { kind, conn } of candidates)
    if (kind === 'verified' && conn.engine !== 'sqlite') silent.delete(conn.container)
  const noServer = new Set<string>()
  await Promise.all(
    [...silent].map(async container => {
      if (await isNoDbServer(container, exec, signal)) noServer.add(container)
    }),
  )
  return candidates.filter(({ conn }) => conn.engine === 'sqlite' || !noServer.has(conn.container))
}
