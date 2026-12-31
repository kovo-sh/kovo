// Which `kovo` a terminal starts. A command Kovo names has to start the Kovo that names it: plain `kovo` does so only when the
// PATH leads there, which a terminal opened before the install does not, and one with an older npm install in front does not.
import { spawn } from 'node:child_process'
import { accessSync, constants, existsSync, readFileSync, realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { AGENT_SCHEMA_VERSION } from './agent-envelope.mjs'
import { npmProgram } from './npm-program.mjs'
import { runWindowsPowerShell } from './runtime/command-context.mjs'
import { fullPathKovo, shellQuote, windowsNotes, windowsProgram } from './user-command.mjs'
import { assertNever, firstProgram, pathOf } from './util.mjs'
import { CLI_VERSION, INSTALL_DIR, isNpxRun, isPlaced } from './version.mjs'

/**
 * @typedef {{ kind: 'placed' } | { kind: 'npm' } | { kind: 'npx' } | { kind: 'checkout' }} ThisKovo `placed`: in `~/.kovo`;
 *   `npm`: a global npm install; `checkout`: run from its source, which no `kovo` on a PATH stands for
 */

/** @returns {ThisKovo} */
function thisKovo() {
  if (isPlaced()) return { kind: 'placed' }
  if (isNpxRun()) return { kind: 'npx' }
  return { kind: INSTALL_DIR.split(/[\\/]/).includes('node_modules') ? 'npm' : 'checkout' }
}

/** The real path, or null when there is nothing. @param {string} path */
const real = path => (existsSync(path) ? realpathSync(path) : null)

/**
 * The first `kovo` in the folders of a PATH. PowerShell takes a `.ps1` before the other endings.
 * @param {{ platform: string }} ctx @param {string} path @returns {string | null}
 */
const firstKovo = (ctx, path) =>
  ctx.platform === 'win32'
    ? firstProgram('kovo', path.split(';'), ['.ps1', '.com', '.exe', '.bat', '.cmd'])
    : firstProgram('kovo', path.split(':'), [''])

/** The package of the npm install that a `kovo` belongs to, by its real path. Null: npm did not put it there. @param {string} file */
function npmPackageOf(ctx, file) {
  // npm links the program on POSIX, and writes scripts beside `node_modules` on Windows.
  const dir = ctx.platform === 'win32' ? join(dirname(file), 'node_modules', '@kovo-sh', 'cli') : join(realpathSync(file), '..', '..')
  const inNpm = basename(dir) === 'cli' && basename(dirname(dir)) === '@kovo-sh' && basename(join(dir, '..', '..')) === 'node_modules'
  return inNpm && existsSync(join(dir, 'package.json')) ? realpathSync(dir) : null
}

/** Whether a `kovo` is this one. The launcher in `.kovo/bin` starts the Kovo beside the folder it is called by. */
const isThisOne = (ctx, file) =>
  isPlaced() ? isLauncher(file) && real(join(dirname(file), '..', 'cli')) === real(INSTALL_DIR) : npmPackageOf(ctx, file) === real(INSTALL_DIR)
const isLauncher = (/** @type {string} */ file) => basename(dirname(file)) === 'bin' && basename(dirname(dirname(file))) === '.kovo'

/**
 * How to call this Kovo in the terminal this process runs in, with the arguments that follow.
 * @param {{ platform: string, homedir: string, env: Record<string, string | undefined> }} ctx @returns {(args: string) => string}
 */
function callHere(ctx) {
  const kovo = thisKovo()
  const leadsHere = () => {
    const first = firstKovo(ctx, pathOf(ctx.env, ctx.platform === 'win32'))
    return first !== null && isThisOne(ctx, first)
  }
  switch (kovo.kind) {
    case 'placed':
      return leadsHere() ? () => 'kovo' : args => fullPathKovo(ctx, args)
    case 'npm': {
      // npm also writes a `kovo.ps1`, which PowerShell's default settings do not run.
      const windows = ctx.platform === 'win32'
      const launcher = join(INSTALL_DIR, '..', '..', '..', ...(windows ? ['kovo.cmd'] : ['..', 'bin', 'kovo']))
      const byName = leadsHere() || !existsSync(launcher)
      const call = byName ? basename(launcher) : windows ? windowsProgram(launcher) : shellQuote(launcher)
      return () => call
    }
    case 'npx':
      return () => `${npmProgram(ctx, 'npx')} @kovo-sh/cli@${CLI_VERSION}`
    case 'checkout':
      return () => 'kovo'
    default:
      return assertNever(kovo, 'install')
  }
}

/**
 * The context whose output names every `kovo` command as this terminal takes it, in answers and in text.
 * @param {object} ctx CLI context @param {string[]} names patterns of the commands a sentence can name without backticks
 */
export function namesKovoHere(ctx, names) {
  const command = new RegExp(`(?<=\`)kovo(?= [^\`]*\`)|(?<![\\w./\\\\@:\`-])kovo(?= (?:${names.join('|')})(?![\\w:-]))`, 'g')
  /** @type {((args: string) => string) | undefined} */
  let call
  const here = (/** @type {string} */ text) =>
    text.replace(command, (_, /** @type {number} */ at) => (call ??= callHere(ctx))(/^[^`\n]*/.exec(text.slice(at))?.[0] ?? ''))
  const notesFor = (/** @type {string} */ text) => (ctx.platform === 'win32' ? windowsNotes(text) : [])
  const deep = (/** @type {unknown} */ value) => {
    if (typeof value === 'string') return here(value)
    if (Array.isArray(value)) return value.map(deep)
    if (typeof value !== 'object' || value === null) return value
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, deep(item)]))
  }
  const told = new Set()
  const line = (/** @type {(text: string) => void} */ print) => (/** @type {string} */ text) => {
    const said = here(String(text))
    print(said)
    for (const { code, message } of notesFor(said)) {
      if (!told.has(code)) print(message)
      told.add(code)
    }
  }
  return {
    ...ctx,
    out: line(ctx.out),
    err: line(ctx.err),
    write: (/** @type {string} */ text) => {
      // Everything else written as it is belongs to someone else: a report, or a message of the MCP server.
      if (!text.startsWith(`{"schemaVersion":"${AGENT_SCHEMA_VERSION}"`)) return ctx.write(text)
      const envelope = deep(JSON.parse(text))
      const warnings = [...envelope.warnings, ...notesFor(Object.values(envelope).map(part => stringsOf(part)).join('\n'))]
      return ctx.write(`${JSON.stringify({ ...envelope, warnings })}\n`)
    },
  }
}

/** Every string in a value. @param {unknown} value @returns {string} */
function stringsOf(value) {
  if (typeof value === 'string') return value
  return typeof value === 'object' && value !== null ? Object.values(value).map(stringsOf).join('\n') : ''
}

/** A shell file can wait for something that never comes. */
const NEW_TERMINAL_MS = 10_000
const [FOUND, END] = ['KOVO_FOUND', 'KOVO_END']
/** A new terminal starts with little more than these; its PATH comes from the system and the shell files, not from this process. */
const SESSION = ['HOME', 'USER', 'LOGNAME', 'LANG', 'ZDOTDIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_RUNTIME_DIR']
const SYSTEM_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'

/**
 * The `kovo` that the user's shell finds in a new terminal: only the shell knows, since its files put folders on the PATH in any
 * order (nvm goes in front of all before it). Null: none, or the shell cannot tell (it is another one, or its files end it).
 * The shell gets a session of its own, so it can neither read from this terminal nor take it over.
 * @param {{ platform: string, env: Record<string, string | undefined>, homedir: string }} ctx @returns {Promise<string | null>}
 */
function askShell(ctx) {
  const shell = ctx.env.SHELL ?? ''
  if (!isAbsolute(shell) || !['bash', 'zsh', 'fish'].includes(basename(shell))) return Promise.resolve(null)
  const env = Object.fromEntries(SESSION.filter(name => ctx.env[name] !== undefined).map(name => [name, ctx.env[name]]))
  const script = `printf '\\n%s\\n' ${FOUND}; command -v kovo; printf '%s\\n' ${END}`
  return new Promise(resolve => {
    // Terminals on macOS start a login shell, those on Linux do not.
    const child = spawn(shell, [...(ctx.platform === 'darwin' ? ['-l'] : []), '-i', '-c', script], {
      cwd: ctx.homedir,
      env: { ...env, SHELL: shell, TERM: 'dumb', PATH: SYSTEM_PATH },
      stdio: ['ignore', 'pipe', 'ignore'],
      detached: true,
    })
    let text = ''
    const settle = (/** @type {string | null} */ found) => {
      clearTimeout(timer)
      // A program that the shell files left running can hold the pipe open.
      child.stdout.destroy()
      child.unref()
      resolve(found)
    }
    const timer = setTimeout(() => {
      // An interactive shell ignores SIGTERM.
      if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
        try {
          process.kill(-child.pid, 'SIGKILL')
        } catch (error) {
          // macOS answers so for a group that has ended and is not collected yet.
          if (/** @type {any} */ (error)?.code !== 'EPERM') throw error
        }
      }
      settle(null)
    }, NEW_TERMINAL_MS)
    child.stdout.setEncoding('utf8').on('data', chunk => {
      text += chunk
      const [, answer] = new RegExp(`\\n${FOUND}\\n([\\s\\S]*?)${END}\\n`).exec(text) ?? []
      // An alias or a function is not a path.
      if (answer !== undefined) settle(isAbsolute(answer.trim()) ? answer.trim() : null)
    })
    child.on('error', () => settle(null))
    child.on('close', () => settle(null))
  })
}

/** The PATH a new terminal on Windows starts with. @param {object} ctx @returns {Promise<string>} '' when Windows does not say */
async function newWindowsPath(ctx) {
  const script =
    '[Console]::OutputEncoding = [Text.Encoding]::UTF8; ' +
    '[Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")'
  const { code, stdout } = await runWindowsPowerShell(ctx, script, { timeoutMs: NEW_TERMINAL_MS })
  return code === 0 ? stdout.trim() : ''
}

/** The line that removes an npm install, whichever Node.js the terminal has: npm looks in the folder of its own. */
function removeLine(ctx, pkg) {
  const windows = ctx.platform === 'win32'
  const prefix = join(pkg, '..', '..', '..', ...(windows ? [] : ['..']))
  const line = `${npmProgram(ctx, 'npm')} uninstall -g --prefix ${windows ? `"${prefix}"` : shellQuote(prefix)} @kovo-sh/cli`
  if (windows) return line
  try {
    accessSync(dirname(pkg), constants.W_OK)
    return line
  } catch (error) {
    if (!['EACCES', 'EROFS'].includes(/** @type {any} */ (error)?.code)) throw error
    return `sudo ${line}`
  }
}

/**
 * What to say when a new terminal would start another `kovo` than this one. Kovo removes nothing by itself.
 * @param {object} ctx CLI context @returns {Promise<{ code: string, message: string }[]>}
 */
export async function otherKovoWarnings(ctx) {
  const { kind } = thisKovo()
  if (kind === 'npx' || kind === 'checkout') return []
  const file = ctx.platform === 'win32' ? firstKovo(ctx, await newWindowsPath(ctx)) : await askShell(ctx)
  if (file === null || isThisOne(ctx, file)) return []
  const pkg = npmPackageOf(ctx, file)
  const version = pkg === null ? '' : ` (version ${JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')).version})`
  const fix = pkg === null
    ? 'It is not from npm, so remove it the way it was installed, or put the folder of this Kovo in front of it on the PATH.'
    : `This line removes it: \`${removeLine(ctx, pkg)}\`. Kovo does not remove it by itself: ask the user first.`
  return [{ code: 'other_kovo', message: `In a new terminal, \`kovo\` starts another Kovo than this one: ${file}${version}. ${fix}` }]
}
