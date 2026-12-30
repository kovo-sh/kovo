/**
 * How a scripted container shows Kovo its SQLite files (`lab-db-discovery.ts`): by its own `find` and `head`, or in the archives
 * of the engine as the runner keeps them ({@link sqliteListing}; {@link treeListing} over a real tree), and as a `docker` program
 * on `PATH` ({@link shimListings}).
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { posix } from 'node:path'
import { Readable } from 'node:stream'
import { sqliteListingOf } from '../../src/server/runtime/lab/lab-sqlite-archive.ts'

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

/** The answer to a listing command over a container that holds the SQLite `files`; null when `argv` is another command. */
export function sqliteListing(argv: readonly string[], files: readonly string[]): string | null {
  const below = (folder: string) =>
    files.filter(file => file === folder || file.startsWith(`${folder}/`))
  const roots = searchedRoots(argv)
  if (roots !== null) return JSON.stringify([...new Set(roots.flatMap(below))])
  // No path here is a link.
  if (argv[2] === 'readlink') return `${argv.at(-1)}\n`
  const isFind = argv[2] === 'find' && argv[3] === '-L'
  const path = isFind ? argv[4] : archivedPath(argv)
  if (path === null || path === undefined) return null
  if (isFind || argv[1] === '-L') {
    if (files.includes(path)) return JSON.stringify([isFind ? path : 'itself'])
    throw new Error(`Error response from daemon: Could not find the file ${path} in container x`)
  }
  return JSON.stringify(below(path).map(file => posix.basename(path) + file.slice(path.length)))
}

/**
 * The answer to `argv` over a real tree: `hostOf` says where a path of the container is here. A program of the container is the
 * real one of this host, over those paths, and an archive is real `tar`'s.
 */
export async function treeListing(
  argv: readonly string[],
  hostOf: (path: string) => string,
): Promise<string | null> {
  const [verb, , program = '', ...words] = argv
  if (verb === 'exec' && ['find', 'ls', 'id', 'readlink'].includes(program)) {
    // The paths come first, or after `--`; what follows them are tests of `find`.
    const tests = words.findIndex((word, at) => at > 0 && word.startsWith('-') && word !== '--')
    const mapped = words.map((word, at) =>
      word.startsWith('/') && word !== '/dev/null' && (tests < 0 || at < tests)
        ? hostOf(word)
        : word,
    )
    const output = execFileSync(program, mapped, { encoding: 'utf8', stdio: 'pipe' })
    const shown = Buffer.from(output.replaceAll(hostOf('/'), '/'))
    return sqliteListingOf(argv, Readable.from([shown])) ?? shown.toString()
  }
  const path = archivedPath(argv)
  if (path === null) return null
  const host = hostOf(path)
  const follow = argv[1] === '-L' ? ['-h'] : []
  const packed = ['-C', posix.dirname(host), ...follow, '-cf', '-', posix.basename(host)]
  const { stdout, stderr } = spawnSync('tar', packed, { maxBuffer: Infinity })
  const archive = async function* () {
    yield stdout
  }
  // `tar` packs an empty archive when there is nothing at the path; the engine says so.
  if (String(stderr).includes('Cannot stat')) throw new Error(String(stderr))
  return sqliteListingOf(argv, archive())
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
