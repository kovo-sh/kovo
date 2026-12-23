/**
 * Where a DB server's data directory lives (`layer: runtime`, `target-log-sql-arm.ts` sibling): the engine-attested
 * mount that holds it. What a statement-log arm leaves behind (`postgresql.auto.conf`, `mysql.general_log`) is in that
 * directory, so a container recreated on the same volume or bind still owes the restore its predecessor's record names.
 */
import { posix } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

export const dataStorageSchema = z.discriminatedUnion('kind', [
  /** A named or anonymous volume, or a host bind, and the data directory's path inside it. */
  z.strictObject({ kind: z.enum(['volume', 'bind']), source: z.string().min(1), path: z.string() }),
  /** The container's own writable layer (or a tmpfs): the data died with the container. */
  z.strictObject({ kind: z.literal('container') }),
  /** Not attested (a record older than this field, a mount type with no stable name): never assumed gone. */
  z.strictObject({ kind: z.literal('unattested') }),
])
export type DataStorage = z.infer<typeof dataStorageSchema>

const mountsSchema = z
  .array(
    z.object({
      Type: z.string(),
      Name: z.string().optional(),
      Source: z.string().optional(),
      Destination: z.string().startsWith('/'),
    }),
  )
  .nullable()

const run = (
  exec: DbPlantExecutor,
  argv: readonly string[],
  signal: AbortSignal,
): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

const idLines = (out: string): string[] =>
  out
    .split('\n')
    .map(line => line.trim())
    .filter(line => line !== '')

/** The storage under `container`'s data directory, which its own server names through `sql`. */
export async function readDataStorage(
  exec: DbPlantExecutor,
  input: {
    readonly container: string
    readonly engine: 'postgres' | 'mysql' | 'mariadb'
    readonly sql: (sql: string) => Promise<string>
    readonly signal: AbortSignal
  },
): Promise<DataStorage> {
  const argv = ['inspect', '--type', 'container', '--format', '{{json .Mounts}}', input.container]
  const mounts = mountsSchema.parse(JSON.parse(await run(exec, argv, input.signal))) ?? []
  if (mounts.length === 0) return { kind: 'container' }
  const named = await input.sql(
    input.engine === 'postgres' ? 'SHOW data_directory' : 'SELECT @@GLOBAL.datadir',
  )
  const dataDir = posix.join(named.trim(), '.')
  if (!dataDir.startsWith('/'))
    throw new Error(`its data directory answered ${JSON.stringify(named)}`)
  const holding = mounts
    .map(mount => ({ mount, path: posix.relative(mount.Destination, dataDir) }))
    .filter(({ path }) => path !== '..' && !path.startsWith('../'))
    // The deepest mount shadows the others: the shortest path left below it.
    .sort((a, b) => a.path.length - b.path.length)[0]
  if (holding === undefined) return { kind: 'container' }
  const { mount, path } = holding
  if (mount.Type === 'tmpfs') return { kind: 'container' }
  if (mount.Type === 'volume' && mount.Name) return { kind: 'volume', source: mount.Name, path }
  if (mount.Type === 'bind' && mount.Source) return { kind: 'bind', source: mount.Source, path }
  return { kind: 'unattested' }
}

/** Whether both are one attested data directory that outlives its container. */
export const sameDataStorage = (a: DataStorage, b: DataStorage): boolean =>
  (a.kind === 'volume' || a.kind === 'bind') &&
  a.kind === b.kind &&
  a.source === b.source &&
  a.path === b.path

/** What became of the data of a container that no longer exists. */
export type RemovedContainerData =
  | { readonly kind: 'gone' }
  /** It outlives the container: the running containers mounting it (their own data directory still to be compared). */
  | { readonly kind: 'kept'; readonly mountedBy: readonly string[] }

export async function removedContainerData(
  exec: DbPlantExecutor,
  storage: DataStorage,
  signal: AbortSignal,
): Promise<RemovedContainerData> {
  switch (storage.kind) {
    case 'container':
      return { kind: 'gone' }
    case 'unattested':
      return { kind: 'kept', mountedBy: [] }
    case 'volume':
      if (!idLines(await run(exec, ['volume', 'ls', '--quiet'], signal)).includes(storage.source))
        return { kind: 'gone' }
      break
    case 'bind':
      break
    default:
      return assertNever(storage)
  }
  const argv = ['ps', '--quiet', '--no-trunc', '--filter', `volume=${storage.source}`]
  return { kind: 'kept', mountedBy: idLines(await run(exec, argv, signal)) }
}
