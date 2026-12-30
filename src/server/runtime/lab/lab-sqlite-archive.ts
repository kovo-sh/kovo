/**
 * The commands that show a live lab's SQLite files as tar archives (`layer: runtime`), for an image that ships no program to search
 * with. Kovo reads the archives by the reader it shares with the lab copy gate (`lab-copy-gate/tar-files.ts`).
 *
 * An archive is as large as what is in it, and binary: the engine runner (`container-engine-runner.ts`) reads it as it comes and
 * keeps only {@link archiveListingOf}. The engine has no way to hand out the first bytes of files without the rest.
 */
import { isSqliteFile, sqliteFilesIn } from '../lab-copy-gate/tar-files.ts'

/** A folder of a container, with what is mounted below it. */
export const folderOnDisk = (container: string, folder: string): string[] => [
  ...['cp', `${container}:${folder}`, '-'],
]

/** The one file a setting names, through any link. */
export const namedFile = (container: string, file: string): string[] => [
  ...['cp', '-L', `${container}:${file}`, '-'],
]

/**
 * What is kept of the archive that one of the commands above writes: the SQLite files in it, as a JSON list of their names there.
 * Null for any other command. Rejects when the archive is cut; a whole one counts whatever the command says at its end.
 */
export function archiveListingOf(
  argv: readonly string[],
  archive: AsyncIterable<Buffer>,
): Promise<string> | null {
  if (argv[0] !== 'cp') return null
  if (argv[1] === '-L')
    return isSqliteFile(archive).then(is => JSON.stringify(is ? ['itself'] : []))
  return sqliteFilesIn(archive).then(files => JSON.stringify(files))
}
