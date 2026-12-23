// Scripts a Windows git checkout gave CRLF line endings the repository does not have (`core.autocrlf=true`). Linux then
// looks for an interpreter named e.g. `ruby\r`, so a container that runs such a script directly fails.
import { closeSync, openSync, readSync } from 'node:fs'
import { join } from 'node:path'
import { userShellQuote } from './user-command.mjs'

/** git options that make a checkout write the repository's own bytes, whatever the user's git config says. */
export const REPO_BYTES = Object.freeze(['-c', 'core.autocrlf=false', '-c', 'core.eol=lf'])
/** Enough of a file to hold its `#!` line. */
const HEAD_BYTES = 512

/** @param {string} file */
function hasCrlfShebang(file) {
  const head = Buffer.alloc(HEAD_BYTES)
  const fd = openSync(file, 'r')
  try {
    return /^#![^\n]*\r\n/.test(head.toString('latin1', 0, readSync(fd, head, 0, HEAD_BYTES, 0)))
  } finally {
    closeSync(fd)
  }
}

/**
 * Tracked `#!` scripts under `folder` that are LF in git's index but CRLF in the working tree, unless the repo's own
 * attributes ask for CRLF. Empty when git is missing or the folder is not a checkout: there is nothing to compare with.
 * @param {{ runner: Function, env: Record<string, string | undefined>, cwd: string }} ctx @param {string} folder
 * @returns {Promise<string[]>}
 */
export async function crlfScripts(ctx, folder) {
  const args = ['-C', folder, '-c', 'core.fsmonitor=false', 'ls-files', '--eol', '-z']
  const res = await ctx.runner('git', args, { cwd: ctx.cwd, env: ctx.env })
  if (res.code !== 0) return []
  return String(res.stdout).split('\0').flatMap(entry => {
    const tab = entry.indexOf('\t')
    const info = entry.slice(0, Math.max(tab, 0))
    if (!/^i\/lf\s+w\/(crlf|mixed)\s/.test(info) || info.includes('eol=crlf')) return []
    const path = entry.slice(tab + 1)
    return hasCrlfShebang(join(folder, path)) ? [path] : []
  })
}

/**
 * An `emit` that also warns about CRLF scripts in the picked app and gives the git commands that fix them (they work
 * in PowerShell and in a POSIX shell). git skips a file it believes is current, so it is dropped from the index first.
 * @template {(status: string, message: string, data?: object, fixes?: any[], warnings?: any[]) => number} E
 * @param {E} emit @param {{ platform: string }} ctx @param {string} folder @param {string[]} scripts
 */
export function withCrlfWarning(emit, ctx, folder, scripts) {
  if (scripts.length === 0) return emit
  const repo = userShellQuote(ctx, ctx.platform === 'win32' ? folder.replaceAll('\\', '/') : folder)
  const files = scripts.map(path => userShellQuote(ctx, path)).join(' ')
  const fix = `git -C ${repo} rm --cached -q -- ${files}; git -C ${repo} ${REPO_BYTES.join(' ')} checkout HEAD -- ${files}`
  const warning = {
    code: 'crlf_scripts',
    message: `${scripts.length} script(s) in the app folder have Windows (CRLF) line endings that the repository does not `
      + 'have, so running them directly in the lab fails (often as "no such file or directory").',
  }
  return (/** @type {string} */ status, /** @type {string} */ message, data = {}, fixes = [], warnings = []) =>
    emit(status, message, data, [
      ...fixes,
      { text: `Restore the scripts' committed line endings (this discards uncommitted changes to them): ${fix}`, command: null },
    ], [...warnings, warning])
}
