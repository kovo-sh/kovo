/**
 * The two ways to read the first bytes of a live lab's files (`layer: runtime`): the container's own `find` and `head`, and, for an
 * image that ships none, tar archives of the engine, by the reader shared with the lab copy gate (`lab-copy-gate/tar-files.ts`).
 *
 * Either output is long (a line for each file, or all that is in it) and binary, so it is never held: whoever runs a
 * {@link SqliteFileQuery} (`DbPlantExecutor.listSqliteFiles`) hands its output to {@link sqliteFilesShownBy} as it comes. The engine
 * hands out no first bytes of files without the rest.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { Result } from '../../core/fx/result.ts'
import { isSqliteFile, SQLITE_MAGIC, sqliteFilesIn } from '../lab-copy-gate/tar-files.ts'
import type { EngineArgvFailure } from './engine-argv-exit-error.ts'

/** An engine command that shows files of a container with their first bytes, and the form it shows them in. */
export interface SqliteFileQuery {
  /** `heads`: what `head -v` prints. `folder`: an archive of a folder. `file`: an archive of what should be one file. */
  readonly shows: 'heads' | 'folder' | 'file'
  readonly argv: readonly string[]
}

/** The SQLite files that a query showed, or why it showed none. `cut_output`: the command ended well, its archive is not whole. */
export type SqliteListing = Result<
  readonly string[],
  EngineArgvFailure | { readonly kind: 'cut_output'; readonly message: string }
>

const FIRST_BYTES = ['-type', 'f', '-size', '+15c', '-exec', 'head', '-c', '16', '-v', '{}']
/** A `find` that has `head` print the first 16 bytes of the files `where` leaves, many at once (`+`) or one by one (`;`). */
export const headsFound = (
  container: string,
  where: readonly string[],
  each: '+' | ';',
): SqliteFileQuery => ({
  shows: 'heads',
  argv: ['exec', container, 'find', ...where, ...FIRST_BYTES, each],
})

/** A folder of a container, with what is mounted below it. */
export const folderOnDisk = (container: string, folder: string): SqliteFileQuery => ({
  shows: 'folder',
  argv: ['cp', `${container}:${folder}`, '-'],
})

/** The one file a setting names, through any link. */
export const namedFile = (container: string, file: string): SqliteFileQuery => ({
  shows: 'file',
  argv: ['cp', '-L', `${container}:${file}`, '-'],
})

/**
 * The SQLite files of a `head -v` output: `==> <path> <==`, then what the file starts with. The 16 bytes of a file never hold the
 * end of such a line and a whole SQLite header, so nothing that is in a file adds one.
 */
async function sqliteHeadsIn(output: AsyncIterable<Buffer>): Promise<string[]> {
  const found: string[] = []
  let text = ''
  for await (const chunk of output) {
    const parts = (text + chunk.toString('latin1')).split(
      ` <==\n${SQLITE_MAGIC.toString('latin1')}`,
    )
    const lastPath = (part: string): string => part.slice(Math.max(0, part.lastIndexOf('==> ')))
    text = lastPath(parts.pop() ?? '')
    for (const part of parts) found.push(Buffer.from(lastPath(part).slice(4), 'latin1').toString())
  }
  return found
}

/**
 * The SQLite files in the output of a query, by the names it gives them (`itself` for the one of a `file`). Rejects when an archive
 * is cut; a whole one counts whatever the command says at its end.
 */
export async function sqliteFilesShownBy(
  { shows }: SqliteFileQuery,
  output: AsyncIterable<Buffer>,
): Promise<readonly string[]> {
  switch (shows) {
    case 'heads':
      return sqliteHeadsIn(output)
    case 'folder':
      return sqliteFilesIn(output)
    case 'file':
      return (await isSqliteFile(output)) ? ['itself'] : []
    default:
      return assertNever(shows)
  }
}
