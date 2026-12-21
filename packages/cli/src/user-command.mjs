// One kovo line for the USER to type in their own terminal. A terminal opened before the install has no
// `~/.kovo/bin` on PATH, so the line reloads the shell config the installer wrote its PATH block into, then runs plain
// `kovo`. Only when that rc file provably holds the block; otherwise the absolute path, which always works.
import { isAbsolute, join, relative, sep } from 'node:path'

/** install/install.sh MARK_BEGIN / MARK_END: the Kovo PATH block the installer writes into rc files. */
const MARK_BEGIN = '# >>> kovo >>>'
const MARK_END = '# <<< kovo <<<'

/**
 * @typedef {{ kind: 'reload', shell: 'bash' | 'zsh' | 'fish', command: string }
 *   | { kind: 'absolute', command: string }} UserCommand
 */

/** Quote one argument for the user's shell (POSIX and fish) only when it needs it. @param {string} value */
export const shellQuote = value => (/^[A-Za-z0-9@%+=:,./_-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`)

/** Quote one argument for PowerShell only when it needs it (a `'` doubles inside single quotes). @param {string} value */
const powerShellQuote = value => (/^[A-Za-z0-9._:\\/-]+$/.test(value) ? value : `'${value.replace(/'/g, "''")}'`)

/**
 * Quote one argument for the shell the user's commands are shaped for (see {@link userKovoCommand}): PowerShell on
 * Windows, POSIX and fish elsewhere. @param {{ platform: string }} ctx @param {string} value
 */
export const userShellQuote = (ctx, value) => (ctx.platform === 'win32' ? powerShellQuote(value) : shellQuote(value))

/** `~/rel` for a file under home (tilde stays unquoted), else the quoted absolute path. */
function shownPath(home, file) {
  const rel = relative(home, file)
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return `~/${shellQuote(rel.split(sep).join('/'))}`
  return shellQuote(file)
}

/** True when the rc file exists and holds a terminated installer PATH block. */
function hasKovoBlock(ctx, file) {
  let text
  try {
    text = ctx.readTextFile(file)
  } catch {
    return false // missing or unreadable rc file: the absolute path is the safe line
  }
  const lines = String(text).split(/\r?\n/)
  const begin = lines.indexOf(MARK_BEGIN)
  return begin !== -1 && lines.indexOf(MARK_END, begin + 1) !== -1
}

/**
 * The kovo command the user types in their own terminal, shaped for their login shell (`SHELL` on this machine).
 * @param {{ env: Record<string, string | undefined>, homedir: string, platform: string,
 *   readTextFile: (path: string) => string }} ctx
 * @param {string} args already shell-quoted arguments, e.g. `setup --key-prompt`
 * @returns {UserCommand}
 */
export function userKovoCommand(ctx, args) {
  if (ctx.platform === 'win32') return { kind: 'absolute', command: `& "$HOME\\.kovo\\bin\\kovo.cmd" ${args}` }
  const absolute = /** @type {UserCommand} */ ({ kind: 'absolute', command: `~/.kovo/bin/kovo ${args}` })
  const shell = String(ctx.env.SHELL ?? '').split('/').pop()
  const home = ctx.homedir
  switch (shell) {
    case 'bash': {
      const rc = join(home, '.bashrc')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)} && kovo ${args}` }
        : absolute
    }
    case 'zsh': {
      const rc = join(String(ctx.env.ZDOTDIR ?? '').trim() || home, '.zshrc')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)} && kovo ${args}` }
        : absolute
    }
    case 'fish': {
      const rc = join(home, '.config', 'fish', 'conf.d', 'kovo.fish')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)}; and kovo ${args}` }
        : absolute
    }
    default:
      return absolute // sh, dash, unknown or unset SHELL: no rc file every new shell is known to read
  }
}
