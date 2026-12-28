// Is a program on this computer the one Kovo pinned? What the program itself says cannot tell: a damaged one says nothing.
import { createHash } from 'node:crypto'

/** @param {string | Uint8Array} bytes */
export const sha256Of = bytes => createHash('sha256').update(bytes).digest('hex')

/**
 * Is `file` there, with exactly the pinned bytes? A file that cannot be read is not.
 * @param {{ readFile(path: string): Promise<string | Uint8Array> }} fs @param {string} file @param {string} sha256
 */
export async function isPinnedFile(fs, file, sha256) {
  try {
    return sha256Of(await fs.readFile(file)) === sha256
  } catch (error) {
    if (['ENOENT', 'ENOTDIR', 'EISDIR', 'EACCES'].includes(/** @type {any} */ (error)?.code)) return false
    throw error
  }
}
