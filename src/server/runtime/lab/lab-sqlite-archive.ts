/**
 * The two ways to read the first bytes of a live lab's files (`layer: runtime`): the container's own `find` and `head`, and, for an
 * image that ships none, tar archives of the engine, by the reader shared with the lab copy gate (`lab-copy-gate/tar-files.ts`).
 *
 * Either output is long (a line for each file, or all that is in it) and binary: the engine runner (`container-engine-runner.ts`)
 * reads it as it comes and keeps only {@link sqliteListingOf}. The engine hands out no first bytes of files without the rest.
 */
import { isSqliteFile, SQLITE_MAGIC, sqliteFilesIn } from '../lab-copy-gate/tar-files.ts'

const FIRST_BYTES = ['-type', 'f', '-size', '+15c', '-exec', 'head', '-c', '16', '-v', '{}']
/** The end of a `find` that has `head` print the first 16 bytes of files, many at once (`+`) or one by one (`;`). */
export const firstBytes = (each: '+' | ';'): string[] => [...FIRST_BYTES, each]

/** A folder of a container, with what is mounted below it. */
export const folderOnDisk = (container: string, folder: string): string[] => [
  ...['cp', `${container}:${folder}`, '-'],
]

/** The one file a setting names, through any link. */
export const namedFile = (container: string, file: string): string[] => [
  ...['cp', '-L', `${container}:${file}`, '-'],
]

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
 * What is kept of the output of one of the commands above: the SQLite files in it, as a JSON list of the names it gives them. Null
 * for any other command. Rejects when an archive is cut; a whole one counts whatever the command says at its end.
 */
export function sqliteListingOf(
  argv: readonly string[],
  output: AsyncIterable<Buffer>,
): Promise<string> | null {
  const isHeads = argv[0] === 'exec' && argv.slice(-11, -1).join(' ') === FIRST_BYTES.join(' ')
  if (!isHeads && argv[0] !== 'cp') return null
  if (argv[1] === '-L') return isSqliteFile(output).then(is => JSON.stringify(is ? ['itself'] : []))
  return (isHeads ? sqliteHeadsIn : sqliteFilesIn)(output).then(files => JSON.stringify(files))
}
