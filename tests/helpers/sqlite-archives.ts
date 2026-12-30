/**
 * The archives a scripted container shows Kovo its SQLite files in (`lab-sqlite-archive.ts`): as the engine runner keeps them
 * ({@link sqliteListing}, {@link treeListing}), and as the tar a `docker` program on `PATH` writes ({@link shimArchives}).
 */
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { posix } from 'node:path'
import { archiveListingOf } from '../../src/server/runtime/lab/lab-sqlite-archive.ts'

/** The path an archive command is about; null for another command, and for folders in memory. */
export const archivedPath = (argv: readonly string[]): string | null => {
  const from = argv[0] !== 'cp' ? null : argv[1] === '-L' ? argv[2] : argv[1]
  return from?.slice(from.indexOf(':') + 1) ?? null
}

/** Whether `argv` has the container pack the folders it keeps in memory. */
export const packsMemory = (argv: readonly string[]): boolean =>
  argv[0] === 'exec' && argv[2] === 'tar'

/** The listing of an archive command over a container that holds the SQLite `files`; null when `argv` is another command. */
export function sqliteListing(argv: readonly string[], files: readonly string[]): string | null {
  const below = (folder: string) =>
    files.filter(file => file === folder || file.startsWith(`${folder}/`))
  if (packsMemory(argv))
    return JSON.stringify(
      argv
        .slice(5)
        .flatMap(below)
        .map(file => file.slice(1)),
    )
  const path = archivedPath(argv)
  if (path === null) return null
  if (argv[1] === '-L') {
    if (files.includes(path)) return JSON.stringify(['itself'])
    throw new Error(`Error response from daemon: Could not find the file ${path} in container x`)
  }
  return JSON.stringify(below(path).map(file => posix.basename(path) + file.slice(path.length)))
}

/** The listing of `argv` over a real tree: `hostOf` says where a path of the container is here. The archive is real `tar`'s. */
export async function treeListing(
  argv: readonly string[],
  hostOf: (path: string) => string,
): Promise<string | null> {
  const path = archivedPath(argv)
  if (path === null) return packsMemory(argv) ? '[]' : null
  const host = hostOf(path)
  const follow = argv[1] === '-L' ? ['-h'] : []
  const packed = ['-C', posix.dirname(host), ...follow, '-cf', '-', posix.basename(host)]
  const tar = spawn('tar', packed, { stdio: ['ignore', 'pipe', 'pipe'] })
  let stderr = ''
  tar.stderr.on('data', chunk => (stderr += String(chunk)))
  const ended = once(tar, 'close')
  const listing = await archiveListingOf(argv, tar.stdout)
  await ended
  // `tar` packs an empty archive when there is nothing at the path; the engine says so.
  if (stderr.includes('Cannot stat')) throw new Error(stderr)
  return listing
}

/** Source of a `docker` program (its words in `argv`) that answers archive commands over the SQLite `files`, and exits. */
export const shimArchives = (files: readonly string[]): string => `
if (argv[0] === 'cp' || (argv[0] === 'exec' && argv[2] === 'tar')) {
  const from = argv[1] === '-L' ? argv[2] : argv[1]
  const path = from.slice(from.indexOf(':') + 1)
  const under = argv[0] === 'cp' ? ${JSON.stringify(files)}.filter(f => f === path || f.startsWith(path + '/')) : []
  const packed = under.flatMap(f => {
    const [header, body] = [Buffer.alloc(512), Buffer.alloc(512)]
    header.write(path.slice(path.lastIndexOf('/') + 1) + f.slice(path.length))
    header.write('00000000020', 124)
    header.write('0', 156)
    body.write('SQLite format 3')
    return [header, body]
  })
  process.stdout.write(Buffer.concat([...packed, Buffer.alloc(1024)]))
  process.exit(0)
}`
