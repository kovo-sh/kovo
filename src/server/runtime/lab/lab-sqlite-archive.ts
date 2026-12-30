/**
 * The commands that show a live lab's SQLite files as tar archives (`layer: runtime`). Kovo reads the archives, by the reader it
 * shares with the lab copy gate (`lab-copy-gate/tar-files.ts`), so no image has to ship a program that searches.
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

/** Folders a container keeps in memory: the engine shows them empty, so the container packs them itself. */
export const foldersInMemory = (container: string, folders: readonly string[]): string[] => [
  ...['exec', container, 'tar', '-cf', '-', ...folders],
]

/**
 * What is kept of the archive that one of the commands above writes: the SQLite files in it, as a JSON list of their names there.
 * Null for any other command. Rejects when the archive is cut; a whole one counts whatever the command says at its end (`tar`
 * complains of a file that it may not read, or that the app writes meanwhile).
 */
export function archiveListingOf(
  argv: readonly string[],
  archive: AsyncIterable<Buffer>,
): Promise<string> | null {
  if (argv[0] === 'cp' && argv[1] === '-L')
    return isSqliteFile(archive).then(is => JSON.stringify(is ? ['itself'] : []))
  if (argv[0] === 'cp' || (argv[0] === 'exec' && argv[2] === 'tar'))
    return sqliteFilesIn(archive).then(files => JSON.stringify(files))
  return null
}
