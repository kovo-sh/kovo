// The JSON files that the user or an agent writes for Kovo. Like the other files of a lab they are UTF-8, and a byte-order mark at the
// start, which Windows PowerShell writes with `Set-Content -Encoding utf8`, is fine.
import { isUtf8 } from 'node:buffer'
import { readFileSync } from 'node:fs'

/** UTF-16 without a mark is valid UTF-8 too, with a NUL in every other place. No text has one. @param {Buffer} bytes */
export const isPlainUtf8 = bytes => isUtf8(bytes) && !bytes.includes(0)
export const NOT_UTF8 =
  'is not saved as UTF-8, and Kovo reads only that. Save it as UTF-8: in an editor with "Save with Encoding", or in PowerShell by ' +
  'writing it with `Set-Content -Encoding utf8` (`>` in Windows PowerShell writes UTF-16).'

/** @param {string} text */
export const withoutMark = text => text.replace(/^\uFEFF/, '')

/** Throws, with what is wrong, when the file is no JSON. @param {string} file */
export function readWrittenJson(file) {
  const bytes = readFileSync(file)
  if (!isPlainUtf8(bytes)) throw new Error(`it ${NOT_UTF8}`)
  return JSON.parse(withoutMark(bytes.toString('utf8')))
}
