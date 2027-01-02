// Read-only code snapshot for the Kovo server: the repo's files (git-tracked plus untracked-but-not-ignored, so
// `.gitignore` drops node_modules and build output; `.git` internals and the lab's `.kovo/.env` secrets never included)
// packed as a tar stream that
// `docker cp -` extracts into the server's data volume, owned by the server user. Zero dependencies: a minimal
// POSIX ustar writer with PAX records for long or non-ASCII paths.
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs'
import { join, posix } from 'node:path'

/**
 * @typedef {(args: string[]) => Promise<{ code: number, stdout: string, stderr: string }>} GitRunner
 * @typedef {{ kind: 'failed', fixBy: 'compose_file' | 'this_computer', reason: string }} GitFailed `this_computer`: git is missing
 * @typedef {{ kind: 'files', files: string[] } | GitFailed} RepoFiles
 *   `files` are repo-relative POSIX paths of regular files.
 * @typedef {{ kind: 'git', files: string[] } | { kind: 'folder', files: string[] } | GitFailed}
 *   CommittableFiles `git`: what git would commit (tracked plus untracked-but-not-ignored); `folder`: a plain folder
 *   (no git), every file walked
 * @typedef {{ prefix: string, uid: number, gid: number }} TarOptions
 */

/** The lab's secrets file (repo-relative POSIX): passed to compose as an env file, never copied or committed. */
export const LAB_ENV_FILE = '.kovo/.env'

/** Directories never copied from a plain (non-git) folder: VCS internals and installed dependencies. */
const FOLDER_SKIP_DIRS = Object.freeze(['.git', 'node_modules'])
const BLOCK = 512
/** ustar's 11-digit octal size field. */
const MAX_TAR_ENTRY_BYTES = 8 ** 11 - 1

/** One read of the code copy: WSL's own message size for a Windows drive (drvfs.cpp, `msize=262144`). */
const READ_PIECE_BYTES = 256 * 1024

/** The exit code of a program that could not be started, from the CLI's runner and from a shell alike. */
const NOT_FOUND = 127

/**
 * @param {string} command @param {string} repo @param {{ code: number, stderr: string }} res @returns {GitFailed}
 */
function gitFailed(command, repo, res) {
  const said = String(res.stderr).trim().slice(-300)
  if (res.code !== NOT_FOUND) {
    return { kind: 'failed', fixBy: 'compose_file', reason: `${command} failed in ${repo} (exit ${res.code}): ${said}` }
  }
  return {
    kind: 'failed',
    fixBy: 'this_computer',
    reason: `git is missing on this computer (not installed, or not on PATH), and Kovo needs it to read the repo ${repo}. ` +
      `Ask the user to install git, then retry. (${said})`,
  }
}

/**
 * Files to snapshot: {@link listCommittable} for the whole repo, minus {@link LAB_ENV_FILE}. The lab's secrets reach
 * the lab only as a compose env file, never through a copy of the code.
 * @param {string} repo host path @param {GitRunner} git
 * @returns {Promise<RepoFiles>}
 */
export async function listRepoFiles(repo, git) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return listed
  return { kind: 'files', files: listed.files.filter(rel => rel !== LAB_ENV_FILE) }
}

/**
 * Regular files under `within` (repo-relative POSIX dir, '' for the whole repo). A git work tree asks git (respecting
 * `.gitignore`); a plain folder is walked, skipping {@link FOLDER_SKIP_DIRS}. Symlinks, submodule gitlinks and other
 * non-regular files are left out.
 * @param {string} repo host path @param {GitRunner} git @param {string} within
 * @returns {Promise<CommittableFiles>}
 */
export async function listCommittable(repo, git, within) {
  if (!existsSync(join(repo, '.git'))) {
    const dir = join(repo, ...within.split('/').filter(Boolean))
    return { kind: 'folder', files: existsSync(dir) ? walk(repo, within) : [] }
  }
  const res = await git([
    '-C',
    repo,
    'ls-files',
    '-z',
    '--cached',
    '--others',
    '--exclude-standard',
    ...(within === '' ? [] : ['--', within]),
  ])
  if (res.code !== 0) return gitFailed('git ls-files', repo, res)
  const names = [...new Set(String(res.stdout).split('\0').filter(Boolean))]
  const files = names
    .filter(rel => !rel.split('/').includes('.git') && isRegularFile(join(repo, rel)))
    .sort()
  return { kind: 'git', files }
}

/**
 * Files under `within` that git ignores (untracked and matched by a `.gitignore`, `.git/info/exclude` or the global
 * excludes file): exactly what {@link listCommittable} leaves out of the code copy. A plain folder ignores nothing.
 * @param {string} repo host path @param {GitRunner} git @param {string} within repo-relative POSIX dir
 * @returns {Promise<{ kind: 'git', files: string[] } | { kind: 'folder' } | GitFailed>}
 */
export async function listIgnored(repo, git, within) {
  if (!existsSync(join(repo, '.git'))) return { kind: 'folder' }
  const args = ['-C', repo, 'ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--', within]
  const res = await git(args)
  if (res.code !== 0) return gitFailed('git ls-files --ignored', repo, res)
  return { kind: 'git', files: [...new Set(String(res.stdout).split('\0').filter(Boolean))].sort() }
}

/** False for a path git still lists but the work tree deleted. */
const isRegularFile = path => lstatSync(path, { throwIfNoEntry: false })?.isFile() === true

/**
 * What `read` says, or null when what it reads is gone by now: the app is worked on while Kovo reads it.
 * @template T @param {() => T} read @returns {T | null}
 */
export function unlessGone(read) {
  try {
    return read()
  } catch (error) {
    if (['ENOENT', 'ENOTDIR'].includes(error?.code ?? error?.cause?.code)) return null
    throw error
  }
}

function walk(root, rel) {
  const out = []
  const list = () => readdirSync(join(root, rel), { withFileTypes: true })
  for (const entry of rel === '' ? list() : (unlessGone(list) ?? [])) {
    const child = rel ? `${rel}/${entry.name}` : entry.name
    if (entry.isDirectory() && !FOLDER_SKIP_DIRS.includes(entry.name))
      out.push(...walk(root, child))
    else if (entry.isFile()) out.push(child)
  }
  return out.sort()
}

/**
 * A tar archive of `files` under `prefix/`, every entry owned by `uid:gid`: directories 0755, files 0644 (0755 when
 * executable on the host). Parent directories are explicit entries so extraction never creates root-owned ones. A file that is gone
 * since it was listed, or no longer a regular one, is left out as if it had been so then. Each file is read when its turn comes: an
 * app can be larger than the memory, so only one file of it is held at a time.
 * @param {string} repo host path @param {string[]} files repo-relative POSIX paths
 * @param {TarOptions} opts
 * @returns {Generator<Buffer, void, undefined>}
 */
function* tarPieces(repo, files, { prefix, uid, gid }) {
  const dirs = new Set([prefix])
  for (const file of files) {
    for (let dir = posix.dirname(file); dir !== '.'; dir = posix.dirname(dir))
      dirs.add(`${prefix}/${dir}`)
  }
  for (const dir of [...dirs].sort())
    yield* entry(`${dir}/`, { type: '5', mode: 0o755, uid, gid, size: 0, mtime: 0 })
  for (const file of files) {
    const path = join(repo, ...file.split('/'))
    const st = lstatSync(path, { throwIfNoEntry: false })
    if (st?.isFile() !== true) continue
    if (st.size > MAX_TAR_ENTRY_BYTES)
      throw new Error(`${file} is too large to copy (${st.size} bytes).`)
    const data = unlessGone(() => readInPieces(path, file, st.size))
    if (data === null) continue
    const mode = st.mode & 0o111 ? 0o755 : 0o644
    const mtime = Math.floor(st.mtimeMs / 1000)
    yield* entry(`${prefix}/${file}`, { type: '0', mode, uid, gid, size: data.length, mtime })
    yield data
    yield pad(data.length)
  }
  yield Buffer.alloc(BLOCK * 2)
}

/**
 * {@link tarPieces} in one piece, for a few small files.
 * @param {string} repo @param {string[]} files @param {TarOptions} opts @returns {Buffer}
 */
export const repoTar = (repo, files, opts) => Buffer.concat([...tarPieces(repo, files, opts)])

/**
 * `docker cp` the files of an app into the container folder `to`, while they are read. Throws when one cannot be read: what Docker
 * says about an archive that was cut off does not name the file.
 * Without `-a`: the archive names the owner already. With it Docker gives every file to the container's user instead, and an older
 * Docker (seen on 26.1.5) looks that user up in the user list of the computer it runs on, and fails when it is not there.
 * @template R
 * @param {(args: string[], options: { feed: import('./feed-input.mjs').Feed }) => Promise<R>} docker
 * @param {string} to `<container>:<folder>` @param {string} repo @param {string[]} files @param {TarOptions} opts @returns {Promise<R>}
 */
export async function copyFilesIn(docker, to, repo, files, opts) {
  /** @type {{ error: unknown } | null} */
  let unread = null
  const pieces = function* () {
    try {
      yield* tarPieces(repo, files, opts)
    } catch (error) {
      unread = { error }
      throw error
    }
  }
  const copied = await docker(['cp', '-', to], { feed: { kind: 'pieces', pieces: pieces() } })
  if (unread !== null) throw /** @type {{ error: unknown }} */ (unread).error
  return copied
}

/**
 * A file's bytes. One read of a large file can fail with ENOMEM on a Windows drive inside WSL, so it is read in pieces.
 * @param {string} path @param {string} name how the user knows the file @param {number} size @returns {Buffer}
 */
export function readInPieces(path, name, size) {
  try {
    const data = Buffer.alloc(size)
    const fd = openSync(path, 'r')
    try {
      let at = 0
      while (at < size) {
        const got = readSync(fd, data, at, Math.min(READ_PIECE_BYTES, size - at), at)
        // The file got shorter since its size was read.
        if (got === 0) break
        at += got
      }
      return data.subarray(0, at)
    } finally {
      closeSync(fd)
    }
  } catch (error) {
    throw new Error(`Kovo could not read ${name} to copy the app: ${error?.message ?? error}`, { cause: error })
  }
}

const pad = size => Buffer.alloc((BLOCK - (size % BLOCK)) % BLOCK)

/** Header block(s) for one entry: a PAX `path` record first when the name does not fit ustar's 100 ASCII bytes. */
function entry(name, meta) {
  const fits = Buffer.byteLength(name) <= 100 && /^[\x20-\x7e]*$/.test(name)
  if (fits) return [header(name, meta)]
  const record = paxRecord('path', name)
  return [
    header('././@PaxHeader', { ...meta, type: 'x', size: record.length, mode: 0o644 }),
    record,
    pad(record.length),
    header(
      Buffer.from(name)
        .subarray(0, 100)
        .toString('latin1')
        .replace(/[^\x20-\x7e]/g, '_'),
      meta,
    ),
  ]
}

/** `"<len> key=value\n"` where `<len>` counts the whole record, itself included. */
function paxRecord(key, value) {
  const body = ` ${key}=${value}\n`
  let len = Buffer.byteLength(body) + 1
  while (String(len).length + Buffer.byteLength(body) !== len)
    len = String(len).length + Buffer.byteLength(body)
  return Buffer.from(`${len}${body}`)
}

function header(name, { type, mode, uid, gid, size, mtime }) {
  const block = Buffer.alloc(BLOCK)
  const put = (value, offset, length) => block.write(value, offset, length, 'latin1')
  const octal = (value, offset, length) =>
    put(`${value.toString(8).padStart(length - 1, '0')}\0`, offset, length)
  put(name, 0, 100)
  octal(mode, 100, 8)
  octal(uid, 108, 8)
  octal(gid, 116, 8)
  octal(size, 124, 12)
  octal(mtime, 136, 12)
  put(' '.repeat(8), 148, 8)
  put(type, 156, 1)
  put('ustar\0', 257, 6)
  put('00', 263, 2)
  let sum = 0
  for (const byte of block) sum += byte
  put(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8)
  return block
}
