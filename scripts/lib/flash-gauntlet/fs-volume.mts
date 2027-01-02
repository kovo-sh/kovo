/**
 * Source text the `fg-file-*` cases' live `node:fs` volumes share (`GauntletCase.liveFiles`, served in a container only).
 */

/** `readOrNull(read)`: null when the path names no such file, as the in-process smoke volume answers; else it throws. */
export const READ_OR_NULL = `
const NO_SUCH_FILE = new Set(['ENOENT', 'ENOTDIR', 'EISDIR'])
function readOrNull(read) {
  try {
    return read()
  } catch (err) {
    if (NO_SUCH_FILE.has(err.code)) return null
    throw err
  }
}
`
