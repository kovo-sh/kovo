/** Path helpers of the case freezer (`case-freezer.mts`, `auto-freeze.mts`): where an emitted case really lives. */
import { existsSync, realpathSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const LIB_DIR = dirname(fileURLToPath(import.meta.url))

/** `dir` with every symlink of its existing part resolved; the not-yet-created tail is kept. */
export function realDirOf(dir: string): string {
  const at = resolve(dir)
  return existsSync(at) ? realpathSync(at) : join(realDirOf(dirname(at)), basename(at))
}

/**
 * POSIX import specifier from `fromDir` to this library dir (`..` for the shipped cases dir). Node resolves a module's
 * relative imports from its real path, so a symlinked `fromDir` is resolved first.
 */
export function libSpecifierFrom(fromDir: string): string {
  const rel = relative(realDirOf(fromDir), LIB_DIR).split(sep).join('/')
  return rel === '' ? '.' : rel.startsWith('.') ? rel : `./${rel}`
}
