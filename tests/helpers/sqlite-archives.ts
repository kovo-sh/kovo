/**
 * How a scripted container shows Kovo its SQLite files (`lab-db-discovery.ts`): as an executor's list of them ({@link sqliteFiles};
 * {@link treeFiles} over a real tree, read as every executor reads it), and as a `docker` program on `PATH` that prints what `find`,
 * `head` and the engine do ({@link shimListings}).
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { posix } from 'node:path'
import { Readable } from 'node:stream'
import { err, ok } from '../../src/server/core/fx/result.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import {
  type SqliteListing,
  sqliteFilesShownBy,
} from '../../src/server/runtime/lab/lab-sqlite-archive.ts'

type ListSqliteFiles = DbPlantExecutor['listSqliteFiles']

/** The answer of a search command that exited with `code` and said `stderr`. */
export const searchExited = (code: number, stderr: string): SqliteListing =>
  err({ kind: 'exited', code, stderr, message: stderr })

/** The path an archive command is about; null for another command. */
export const archivedPath = (argv: readonly string[]): string | null => {
  const from = argv[0] !== 'cp' ? null : argv[1] === '-L' ? argv[2] : argv[1]
  return from?.slice(from.indexOf(':') + 1) ?? null
}

/** The folders that the `find` of a container is to search; null for another command. */
export const searchedRoots = (argv: readonly string[]): readonly string[] | null =>
  argv[0] === 'exec' && argv[2] === 'find' && argv.includes('-xdev')
    ? argv.slice(3, argv.indexOf('-xdev'))
    : null

/** What `find` and `head` print of the SQLite `files`. */
const headListing = (files: readonly string[]): string =>
  files.map(file => `==> ${file} <==\nSQLite format 3\0`).join('\n')

/** The answer to `readlink -f` in a container without links; null for another command. */
export const realPath = (argv: readonly string[]): string | null =>
  argv[2] === 'readlink' ? `${argv.at(-1)}\n` : null

/** The list of a container that holds the SQLite `files`; no path in it is a link. */
export const sqliteFiles =
  (files: readonly string[]): ListSqliteFiles =>
  async ({ argv, shows }) => {
    const below = (folder: string) =>
      files.filter(file => file === folder || file.startsWith(`${folder}/`))
    const roots = searchedRoots(argv)
    if (roots !== null) return ok([...new Set(roots.flatMap(below))])
    // One file: `find -L <path>`, or an archive of it.
    const path = archivedPath(argv) ?? argv[4] ?? ''
    if (shows === 'folder')
      return ok(below(path).map(file => posix.basename(path) + file.slice(path.length)))
    if (files.includes(path)) return ok([shows === 'file' ? 'itself' : path])
    return searchExited(
      1,
      `Error response from daemon: Could not find the file ${path} in container x`,
    )
  }

/**
 * What a program of the container prints over a real tree, null when `argv` runs none of those a search asks: `hostOf` says where a
 * path of the container is here. It is the real program of this host, over those paths.
 */
export async function treeProgram(
  argv: readonly string[],
  hostOf: (path: string) => string,
): Promise<string | null> {
  const [verb, , program = '', ...words] = argv
  if (verb !== 'exec' || !['find', 'ls', 'id', 'readlink'].includes(program)) return null
  // The paths come first, or after `--`; what follows them are tests of `find`.
  const tests = words.findIndex((word, at) => at > 0 && word.startsWith('-') && word !== '--')
  const mapped = words.map((word, at) =>
    word.startsWith('/') && word !== '/dev/null' && (tests < 0 || at < tests) ? hostOf(word) : word,
  )
  const output = execFileSync(program, mapped, { encoding: 'utf8', stdio: 'pipe' })
  return output.replaceAll(hostOf('/'), '/')
}

/** The SQLite files that a query shows over such a tree; an archive is real `tar`'s. */
export const treeFiles =
  (hostOf: (path: string) => string): ListSqliteFiles =>
  async query => {
    const { argv, shows } = query
    if (shows === 'heads') {
      try {
        const heads = await treeProgram(argv, hostOf)
        return ok(await sqliteFilesShownBy(query, Readable.from([Buffer.from(heads ?? '')])))
      } catch (error) {
        const { status, stderr } = error as { readonly status?: unknown; readonly stderr?: unknown }
        if (typeof status !== 'number') throw error
        return searchExited(status, String(stderr))
      }
    }
    const host = hostOf(archivedPath(argv) ?? '')
    const follow = shows === 'file' ? ['-h'] : []
    const packed = ['-C', posix.dirname(host), ...follow, '-cf', '-', posix.basename(host)]
    const { stdout, stderr } = spawnSync('tar', packed, { maxBuffer: Infinity })
    // `tar` packs an empty archive when there is nothing at the path; the engine says so.
    if (String(stderr).includes('Cannot stat')) return searchExited(1, String(stderr))
    return ok(await sqliteFilesShownBy(query, Readable.from([stdout])))
  }

/** Source of a `docker` program (its words in `argv`) that answers the listing commands over the SQLite `files`, and exits. */
export const shimListings = (files: readonly string[]): string => `
if (argv[0] === 'exec' && argv[2] === 'find') {
  process.stdout.write(${JSON.stringify(headListing(files))})
  process.exit(0)
}
if (argv[0] === 'cp') {
  const from = argv[1] === '-L' ? argv[2] : argv[1]
  const path = from.slice(from.indexOf(':') + 1)
  const under = ${JSON.stringify(files)}.filter(f => f === path || f.startsWith(path + '/'))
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
