/**
 * One-line, host-path-free cause of a code-graph failure. The text reaches sandboxed workers (`skipped_files`, the
 * plane's build status), so a filesystem error is reduced to its errno + syscall and absolute paths are dropped.
 */
import { isAbsolute } from 'node:path'

const PATH_OPENERS = new Set(['"', "'", '`', '('])

function namesHostPath(word: string): boolean {
  let i = 0
  while (PATH_OPENERS.has(word.charAt(i))) i++
  const bare = word.slice(i)
  return bare.startsWith('file:') || isAbsolute(bare)
}

export function codeGraphFailureReason(err: unknown): string {
  const { code, syscall } = (err ?? {}) as NodeJS.ErrnoException
  if (typeof code === 'string') return syscall ? `${code} (${syscall})` : code
  const text = err instanceof Error ? `${err.name}: ${err.message}` : String(err)
  const [firstLine = ''] = text.split('\n')
  return firstLine
    .split(' ')
    .map(w => (namesHostPath(w) ? '<host path>' : w))
    .join(' ')
}
