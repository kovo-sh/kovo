/**
 * One-line, host-path-free cause of a code-graph failure. The text reaches sandboxed workers (`coverage_gaps`, the
 * plane's build status), so a filesystem error is reduced to its errno + syscall and absolute paths are dropped.
 */
import { isAbsolute } from 'node:path'

function namesHostPath(word: string): boolean {
  // Error texts quote or parenthesize paths (`'/a/b'`, `(/a/b:1:2)`), so one leading punctuation mark is ignored.
  return [word, word.slice(1)].some(w => w.startsWith('file:') || isAbsolute(w))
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
