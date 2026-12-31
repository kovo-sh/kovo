// The lab's private JSON files. Each is replaced as a whole, so a stop in the middle leaves the one before, and only the
// user the server runs as can read it, unless the caller says otherwise. An error names the file, never what it holds.
import { chmodSync, readFileSync, renameSync, writeFileSync } from 'node:fs'

/** @param {string} path @returns {any} undefined: there is no such file */
export function readJsonFile(path) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === 'ENOENT') return undefined
    throw error
  }
  try {
    return JSON.parse(text)
  } catch {
    // The parser's own message quotes the file, which may hold keys and passwords.
    throw new Error(`${path} is not valid JSON`)
  }
}

/** @param {string} path @param {unknown} value @param {number} [mode] who may read it */
export function writeJsonFile(path, value, mode = 0o600) {
  writeFileSync(`${path}.new`, JSON.stringify(value), { mode })
  chmodSync(`${path}.new`, mode) // whatever the process's own mask leaves out
  renameSync(`${path}.new`, path)
}
