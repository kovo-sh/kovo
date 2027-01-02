// One kovo line for the USER to type in their own terminal. A terminal opened before the install has no
// `~/.kovo/bin` on PATH, so the line reloads the shell config the installer wrote its PATH block into, then runs plain
// `kovo`. Only when that rc file provably holds the block; otherwise the absolute path, which always works.
import { isAbsolute, join, relative, sep } from 'node:path'

/** Around the Kovo PATH block that an install writes into rc files (`install-layout.mjs`). */
export const MARK_BEGIN = '# >>> kovo >>>'
export const MARK_END = '# <<< kovo <<<'

/**
 * @typedef {{ kind: 'reload', shell: 'bash' | 'zsh' | 'fish', command: string }
 *   | { kind: 'absolute', command: string }} UserCommand
 */

/** The shell a printed command is for: the user's own, on this computer. `platform` is injectable for tests. */
export const THIS_COMPUTER = Object.freeze({ platform: process.platform })

/** Control characters, line and paragraph separators, invisible format characters and lone surrogates. */
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u
/** Whether Kovo may keep a path or URL it will print later (one with a line break is refused on every OS). @param {string} value */
export const isPrintable = value => !UNPRINTABLE.test(value)

/**
 * Quote one argument for sh, bash, zsh and fish, only when it needs it. fish reads `\'` and `\\` as escapes inside single
 * quotes and the others do not, so both characters stand outside the quotes, where all four read `\'` and `\\` alike.
 * @param {string} value
 */
export const shellQuote = value =>
  /^[A-Za-z0-9@+:,./_-][A-Za-z0-9@%+=:,./_-]*$/.test(value) ? value : `'${value.replace(/['\\]/g, c => `'\\${c}'`)}'`

/** PowerShell ends a single-quoted string at any of these; doubled, it is one character of the string. */
const powerShellString = (/** @type {string} */ value) => `'${value.replace(/['\u2018-\u201b]/g, '$&$&')}'`

/** Words PowerShell, `cmd.exe` and Node all pass on as they are: a flag, or a value that is not shaped like one. */
const WINDOWS_BARE = /^(?:--|--?[A-Za-z][A-Za-z-]*|[A-Za-z0-9._:\\/][A-Za-z0-9._:=\\/-]*)$/

/**
 * One argument for PowerShell 5.1 or 7, or null when no form is provably safe.
 *
 * `kovo` is a batch file (`kovo.cmd`), so its arguments pass three parsers. PowerShell drops the quotes it reads and, for a
 * batch file in every version, adds none around an argument without spaces. `cmd.exe` then reads the line: `&`, `|`, `<`,
 * `>` and `^` are plain text only between two `"`, it knows no escape for a `"`, and it replaces `%NAME%` even there. Node
 * reads `\"` as a quote character. So a value goes in as `'"value"'`, which reaches `cmd.exe` as `"value"` with nothing in
 * it that could end the quotes (`"`) or be replaced (`%`); a backslash before the closing `"` is doubled for Node.
 *
 * Any other program (git) is an `.exe`: no `cmd.exe`, and PowerShell 7.3 passes inner quotes on, so it gets none.
 * @param {string} program @param {string} value @returns {string | null}
 */
function windowsQuote(program, value) {
  if (!isPrintable(value) || value.includes('"')) return null
  if (program !== 'kovo') {
    if (value === '' || value.endsWith('\\')) return null
    return WINDOWS_BARE.test(value) ? value : powerShellString(value)
  }
  if (value.includes('%')) return null
  return WINDOWS_BARE.test(value) ? value : powerShellString(`"${value.replace(/\\+$/, '$&$&')}"`)
}

/** @param {{ platform: string }} ctx @param {string} program @param {string} value @returns {string | null} */
function quote(ctx, program, value) {
  if (ctx.platform === 'win32') return windowsQuote(program, value)
  // A line break inside single quotes is text; a terminal acts on the other control characters while a line is pasted.
  return isPrintable(value.replaceAll('\n', '')) ? shellQuote(value) : null
}

/** Whether a printed `kovo` command can carry the value itself. @param {string} value @param {{ platform: string }} [ctx] */
export const canPrint = (value, ctx = THIS_COMPUTER) => quote(ctx, 'kovo', value) !== null

const LEFT_OUT = ', which Kovo left out because a shell could misread it>'
/** Whether a value is the placeholder Kovo prints for one it cannot print, passed back unchanged. @param {unknown} value */
export const isLeftOut = value => typeof value === 'string' && value.endsWith(LEFT_OUT)

/** The value quoted, or a placeholder that says what goes there. */
function printed(/** @type {{ platform: string }} */ ctx, /** @type {string} */ program, /** @type {string} */ value, /** @type {string} */ name) {
  return quote(ctx, program, value) ?? /** @type {string} */ (quote(ctx, program, `<the ${name} value${LEFT_OUT}`))
}

/**
 * Quote one argument of a `kovo` command for the shell the user's commands are shaped for (see {@link userKovoCommand}):
 * PowerShell on Windows, POSIX and fish elsewhere. A value no form is safe for becomes a `<placeholder>` naming it.
 * @param {{ platform: string }} ctx @param {string} value @param {string} [name] what the value is, e.g. `--repo`
 */
export const userShellQuote = (ctx, value, name = 'missing') => printed(ctx, 'kovo', value, name)

/**
 * A command to print, from its argument list: every argument is quoted here, so no caller can forget to.
 * @param {string} program `kovo`, or a program that is not a batch file on Windows @param {string[]} args
 * @param {{ platform: string }} [ctx]
 */
export function printedCommand(program, args, ctx = THIS_COMPUTER) {
  const words = args.map((arg, i) => printed(ctx, program, arg, /^--?[A-Za-z][A-Za-z-]*$/.test(args[i - 1] ?? '') ? args[i - 1] : 'missing'))
  return [program, ...words].join(' ')
}

/** A `kovo …` command to print ({@link printedCommand}). @param {string[]} args @param {{ platform: string }} [ctx] */
export const kovoCommand = (args, ctx = THIS_COMPUTER) => printedCommand('kovo', args, ctx)

/**
 * The command that runs now, once more.
 * @param {object} ctx @param {string} command @param {Record<string, any>} flags as `cli.mjs` gives them: `--no-wait` is `wait: false`
 */
export const sameCommand = (ctx, command, flags) => kovoCommand([command, ...Object.entries(flags).flatMap(([flag, value]) =>
  (flag === 'wait' ? (value === false ? ['--no-wait'] : []) : value === undefined || value === false ? [] : [`--${flag}`, ...(value === true ? [] : [String(value)])]))], ctx)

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
 * A Windows path that PowerShell and `cmd.exe` both read as one plain word, so it starts the program in either. Any other
 * character (a space, `&`, `(`, `'`, `$`, `%`, ...) needs quotes, and a quoted program needs `&` in PowerShell, which `cmd.exe`
 * does not know: then each shell has its own form.
 */
const WINDOWS_WORD = /^[A-Za-z]:(?:\\[\p{L}\p{N}\p{M}._~-]+)+$/u
const POWERSHELL_KOVO = '& "$HOME\\.kovo\\bin\\kovo.cmd"'
const CMD_KOVO = '"%USERPROFILE%\\.kovo\\bin\\kovo.cmd"'

/**
 * The installed `kovo` by its full path, as a terminal takes it. It works before `~/.kovo/bin` is on the PATH. On Windows a
 * user folder with a space or a sign in its name gives the PowerShell form, and {@link windowsNotes} the one for `cmd.exe`. So
 * do arguments quoted for PowerShell: `cmd.exe` would hand them on with the wrong quotes, and refuses the whole line this way.
 * @param {{ platform: string, homedir?: string }} ctx @param {string} [args] the rest of the printed line
 */
export function fullPathKovo(ctx, args = '') {
  if (ctx.platform !== 'win32') return '~/.kovo/bin/kovo'
  const path = `${ctx.homedir}\\.kovo\\bin\\kovo.cmd`
  return WINDOWS_WORD.test(path) && !args.includes(`'"`) ? path : POWERSHELL_KOVO
}

/** A program by its path; the PowerShell form when no single one does. @param {string} path */
export const windowsProgram = path => (WINDOWS_WORD.test(path) ? path : `& ${powerShellString(path)}`)

const NPX_CMD = "Type `.cmd` with npx and npm on Windows: PowerShell's default settings do not run them without it."

/**
 * What a reader on Windows has to know about the commands in `text`.
 * @param {string} text @returns {{ code: string, message: string }[]}
 */
export function windowsNotes(text) {
  return [
    ...(text.includes(POWERSHELL_KOVO)
      ? [{ code: 'cmd_form', message: `\`${POWERSHELL_KOVO}\` is for PowerShell. In cmd, type \`${CMD_KOVO}\` in its place.` }]
      : []),
    ...(/\bkovo(?:\.cmd"?)? [^\n`]*'"/.test(text)
      ? [{ code: 'cmd_quotes', message: `A value between \`'"\` and \`"'\` is quoted for PowerShell. In cmd, type only the \`"\`.` }]
      : []),
    ...(/\bnp[mx]\.cmd /.test(text) ? [{ code: 'npx_cmd', message: NPX_CMD }] : []),
  ]
}

/** A help text for this system. @param {{ platform: string }} ctx @param {string} text */
export const helpFor = (ctx, text) =>
  ctx.platform === 'win32' && /\bnpx /.test(text) ? `${text.replace(/\bnpx /g, 'npx.cmd ')}\n\n${NPX_CMD}` : text

/**
 * The kovo command the user types in their own terminal, shaped for their login shell (`SHELL` on this machine).
 * @param {{ env: Record<string, string | undefined>, homedir: string, platform: string,
 *   readTextFile: (path: string) => string }} ctx
 * @param {string[]} args the arguments, e.g. `['setup', '--key-prompt']`
 * @returns {UserCommand}
 */
export function userKovoCommand(ctx, args) {
  const command = kovoCommand(args, ctx)
  const rest = command.slice('kovo'.length)
  const absolute = /** @type {UserCommand} */ ({ kind: 'absolute', command: `${fullPathKovo(ctx, rest)}${rest}` })
  if (ctx.platform === 'win32') return absolute
  const shell = String(ctx.env.SHELL ?? '').split('/').pop()
  const home = ctx.homedir
  switch (shell) {
    case 'bash': {
      const rc = join(home, '.bashrc')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)} && ${command}` }
        : absolute
    }
    case 'zsh': {
      const rc = join(String(ctx.env.ZDOTDIR ?? '').trim() || home, '.zshrc')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)} && ${command}` }
        : absolute
    }
    case 'fish': {
      const rc = join(home, '.config', 'fish', 'conf.d', 'kovo.fish')
      return hasKovoBlock(ctx, rc)
        ? { kind: 'reload', shell, command: `source ${shownPath(home, rc)}; and ${command}` }
        : absolute
    }
    default:
      return absolute // sh, dash, unknown or unset SHELL: no rc file every new shell is known to read
  }
}
