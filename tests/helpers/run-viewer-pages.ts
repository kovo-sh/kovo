/**
 * The run viewer's built pages, shared by every test file of this checkout: built once per content of what goes into
 * them, by whichever file asks first, and only read after that.
 *
 * @live-state: a build output like `build/`, kept in this checkout's `.kovo/` under the digest of its inputs, never edited.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
/** Every directory the build reads: Tailwind scans all of `src/` for class names, not only what the pages import. */
const INPUT_DIRS = ['src', 'tools/run-viewer']
/** The transform settings and the installed packages. */
const INPUT_FILES = ['tsconfig.json', 'package-lock.json', 'node_modules/.package-lock.json']
/** Far longer than a build takes: it only bounds the wait on a build that hangs. */
const LOCK_WAIT_MS = 120_000

function inputsDigest(): string {
  const files = INPUT_DIRS.flatMap(dir =>
    readdirSync(join(REPO_ROOT, dir), { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => relative(REPO_ROOT, join(entry.parentPath, entry.name))),
  )
  const hash = createHash('sha256').update(`${process.version}\n${process.env.NODE_ENV ?? ''}\n`)
  for (const file of [...files.sort(), ...INPUT_FILES]) {
    const path = join(REPO_ROOT, file)
    const bytes = existsSync(path) ? readFileSync(path) : null
    hash.update(`${file}\0${bytes?.length ?? 'missing'}\0`).update(bytes ?? '')
  }
  return hash.digest('hex')
}

/** The directory of the pages built from this checkout as it is now. */
export function ensureRunViewerPages(): string {
  const cache = join(REPO_ROOT, '.kovo/run-viewer-pages')
  const digest = inputsDigest()
  const pages = join(cache, digest)
  if (existsSync(pages)) return pages
  mkdirSync(cache, { recursive: true })
  // SQLite's file lock ends with its process, so a killed build never blocks the next one.
  using lock = new DatabaseSync(join(cache, 'lock.sqlite'), { timeout: LOCK_WAIT_MS })
  lock.exec('BEGIN EXCLUSIVE')
  if (existsSync(pages)) return pages // built while this process waited
  const unfinished = join(cache, 'unfinished')
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', unfinished, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  assert.equal(inputsDigest(), digest, 'the sources changed while the viewer pages were built')
  renameSync(unfinished, pages) // whole or not there at all
  return pages
}
