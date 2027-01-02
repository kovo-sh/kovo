/** The operator's `model-presets.json` as bytes. Node builtins only: the merge host's pool sync has no npm packages. */
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

export const MODEL_PRESETS_FILENAME = 'model-presets.json'

/** The bytes of `<dataDir>/model-presets.json`, or `null` when there is none. A symlink or any other non-file throws. */
export function readModelPresetsFile(dataDir: string): Buffer | null {
  const path = join(dataDir, MODEL_PRESETS_FILENAME)
  let fd: number
  try {
    fd = openSync(path, constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDONLY)
  } catch (err) {
    const { code } = err as NodeJS.ErrnoException
    if (code === 'ENOENT') return null
    if (code === 'ELOOP') throw new Error(`${path} must not be a symbolic link`)
    throw err
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`${path} is not a regular file`)
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}
