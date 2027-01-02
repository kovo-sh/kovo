// The `kovo` command of a permanent install: the launcher in `~/.kovo/bin` and its place on the PATH, for `npx @kovo-sh/cli setup`
// and `bin/install.mjs`. install/install.sh and install/install.ps1 write the same ones, each with its own copy of these rules: they
// also install releases that do not have `bin/install.mjs`. `tests/npx-setup-installs-kovo.test.mjs` compares every file the first
// three leave, and the launcher of install.ps1.
import { randomUUID } from 'node:crypto'
import {
  accessSync, appendFileSync, chmodSync, chownSync, constants, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync,
  renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { replaceFile } from './private-file.mjs'
import { MARK_BEGIN, MARK_END } from './user-command.mjs'
import { MIN_NODE_VERSION } from './version.mjs'
import { addToUserPath } from './windows-user-path.mjs'

const INSTALLERS = 'https://raw.githubusercontent.com/kovo-sh/kovo'

/**
 * @typedef {{ systemNode: string, version: string } | { systemNode: string, ref: string }} Launcher `systemNode`: the Node.js to run
 *   on when Kovo has none of its own ('' for none, then the one on the PATH). `version` of a release, or the git `ref` this Kovo was
 *   installed from: the launcher names its installer when there is no Node.js at all
 */

/** Ends with 0 on a Node.js that is new enough. @param {string} quote */
const nodeCheck = quote =>
  `var v=process.versions.node.split(${quote}.${quote}).map(Number),m=[${MIN_NODE_VERSION.replaceAll('.', ',')}];` +
  'for(var i=0;i<3;i++){if(v[i]>m[i])process.exit(0);if(v[i]<m[i])process.exit(1)}'

/**
 * The git ref whose installer a launcher names, and the ref that installer has to be told: it picks the newest release by itself,
 * which is older than a prerelease. @param {Launcher} launcher @returns {{ of: string, told: string | null }}
 */
function installerRef(launcher) {
  if ('ref' in launcher) return { of: launcher.ref, told: launcher.ref }
  const of = `v${launcher.version}`
  return { of, told: launcher.version.includes('-') ? of : null }
}

/** @param {string} value */
const shString = value => `'${value.replaceAll("'", `'\\''`)}'`

/** `~/.kovo/bin/kovo`. @param {Launcher} launcher */
export function posixLauncher(launcher) {
  const { of, told } = installerRef(launcher)
  return `#!/bin/sh
# Kovo CLI shim (written by the Kovo installer): runs the CLI in ~/.kovo with the private Node runtime when present,
# otherwise with the system Node the installer found (empty when it downloaded the private runtime), otherwise with
# the \`node\` on PATH: a system update can remove the folder the found Node was in.
SYSTEM_NODE=${shString(launcher.systemNode)}
REINSTALL='${INSTALLERS}/${of}/install/install.sh | ${told === null ? '' : `KOVO_INSTALL_REF=${told} `}sh'
NODE_MIN='${MIN_NODE_VERSION}'
NODE_OK='${nodeCheck('"')}'
KOVO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
if [ -x "$KOVO_ROOT/runtime/node/bin/node" ]; then
  exec "$KOVO_ROOT/runtime/node/bin/node" "$KOVO_ROOT/cli/bin/kovo.mjs" "$@"
fi
for node in "$SYSTEM_NODE" "$(command -v node 2>/dev/null)"; do
  if [ -n "$node" ] && [ -x "$node" ] && "$node" -e "$NODE_OK" >/dev/null 2>&1; then
    exec "$node" "$KOVO_ROOT/cli/bin/kovo.mjs" "$@"
  fi
done
FETCH='curl -fsSL'
if ! command -v curl >/dev/null 2>&1 && command -v wget >/dev/null 2>&1; then FETCH='wget -qO-'; fi
# Without Node.js nothing else can answer an agent: the one envelope it reads on stdout. No path is in it, so no value in
# it needs escaping (REINSTALL holds a checked repo and ref).
for arg in "$@"; do
  [ "$arg" = '--json' ] || continue
  message="The Node.js that runs Kovo is missing or older than $NODE_MIN. Re-run the Kovo installer: it keeps your setup and data."
  printf '{"schemaVersion":"kovo.agent/v1","command":"kovo","status":"env_missing","exitCode":4,"data":{"message":"%s"},' "$message"
  printf '"warnings":[],"remediation":[{"code":"next_step","message":"%s","command":"%s"}],' \\
    'Re-run the Kovo installer, then run the same kovo command again' "$FETCH $REINSTALL -s -- --no-setup"
  printf '"telemetry":{"durationMs":0,"runId":null}}\\n'
  exit 4
done
printf 'kovo: Node.js %s is missing or older than %s; re-run the Kovo installer: %s %s\\n' \\
  "\${SYSTEM_NODE:-$KOVO_ROOT/runtime/node/bin/node}" "$NODE_MIN" "$FETCH" "$REINSTALL" >&2
exit 1
`
}

/**
 * A path as a batch file can hold it. cmd.exe reads the file in the console's own code page, so a name such as `José` in it
 * becomes another one: the home folder goes in as the variable that holds it, and any other path must be plain ASCII ('' if not).
 * @param {string} path @param {string} home
 */
function batchPath(path, home) {
  const inHome = home !== '' && path.toLowerCase().startsWith(`${home.toLowerCase()}\\`)
  const rest = (inHome ? path.slice(home.length) : path).replaceAll('%', '%%')
  if (!/^[\x20-\x7e]*$/.test(rest)) return ''
  return inHome ? `%USERPROFILE%${rest}` : rest
}

/** `~\.kovo\bin\kovo.cmd`. @param {Launcher} launcher @param {string} home */
export function windowsLauncher(launcher, home) {
  const { of, told } = installerRef(launcher)
  const fromRef = told === null ? '' : `$env:KOVO_INSTALL_REF='${told}'; `
  const installer = `irm ${INSTALLERS}/${of}/install/install.ps1`
  const envelope = {
    schemaVersion: 'kovo.agent/v1',
    command: 'kovo',
    status: 'env_missing',
    exitCode: 4,
    data: {
      message: `The Node.js that runs Kovo is missing or older than ${MIN_NODE_VERSION}. Re-run the Kovo installer in PowerShell: ` +
        'it keeps your setup and data.',
    },
    warnings: [],
    remediation: [
      {
        code: 'next_step',
        message: 'Re-run the Kovo installer in PowerShell, then run the same kovo command again',
        command: `$env:KOVO_INSTALL_NO_SETUP='1'; ${fromRef}${installer} | iex`,
      },
    ],
    telemetry: { durationMs: 0, runId: null },
  }
  const check = nodeCheck("'")
  return [
    '@echo off',
    'rem Kovo CLI shim (written by the Kovo installer): runs the CLI in %USERPROFILE%\\.kovo with the private Node runtime',
    'rem when present, otherwise with the system Node the installer found (empty when it downloaded the runtime),',
    'rem otherwise with the node.exe on PATH: an update can remove the folder the found Node was in.',
    'setlocal',
    'set "KOVO_ROOT=%~dp0.."',
    `set "SYSTEM_NODE=${batchPath(launcher.systemNode, home)}"`,
    'if exist "%KOVO_ROOT%\\runtime\\node\\node.exe" goto private',
    'if not defined SYSTEM_NODE goto onpath',
    'if not exist "%SYSTEM_NODE%" goto onpath',
    `"%SYSTEM_NODE%" -e "${check}" >nul 2>&1 || goto onpath`,
    '"%SYSTEM_NODE%" "%KOVO_ROOT%\\cli\\bin\\kovo.mjs" %*',
    'exit /b %ERRORLEVEL%',
    ':onpath',
    'set "PATH_NODE="',
    'for %%N in (node.exe) do set "PATH_NODE=%%~$PATH:N"',
    'if not defined PATH_NODE goto stale',
    `"%PATH_NODE%" -e "${check}" >nul 2>&1 || goto stale`,
    '"%PATH_NODE%" "%KOVO_ROOT%\\cli\\bin\\kovo.mjs" %*',
    'exit /b %ERRORLEVEL%',
    ':private',
    '"%KOVO_ROOT%\\runtime\\node\\node.exe" "%KOVO_ROOT%\\cli\\bin\\kovo.mjs" %*',
    'exit /b %ERRORLEVEL%',
    ':stale',
    'if "%~1"=="" goto plain',
    'if "%~1"=="--json" goto json',
    'shift /1',
    'goto stale',
    ':json',
    `echo ${JSON.stringify(envelope)}`,
    'exit /b 4',
    ':plain',
    'if not defined SYSTEM_NODE set "SYSTEM_NODE=%KOVO_ROOT%\\runtime\\node\\node.exe"',
    `>&2 echo kovo: Node.js %SYSTEM_NODE% is missing or older than ${MIN_NODE_VERSION}; re-run the Kovo installer in PowerShell: ` +
      `${fromRef}${installer} ^| iex`,
    'exit /b 1',
    '',
  ].join('\r\n')
}

/** The launcher in `binDir`. @param {{ platform: string }} ctx @param {string} binDir */
export const launcherFile = (ctx, binDir) => join(binDir, ctx.platform === 'win32' ? 'kovo.cmd' : 'kovo')

/**
 * Write the launcher into `binDir`, unless it is there already. An older Kovo that npx runs calls this function of the one it keeps.
 * @param {{ platform: string, homedir: string }} ctx @param {string} binDir @param {Launcher} launcher
 */
export function writeLauncher(ctx, binDir, launcher) {
  const windows = ctx.platform === 'win32'
  const file = launcherFile(ctx, binDir)
  const text = windows ? windowsLauncher(launcher, ctx.homedir) : posixLauncher(launcher)
  if (readOrNull(file, 'utf8') === text) return
  const tmp = join(binDir, 'kovo.tmp')
  writeFileSync(tmp, text)
  chmodSync(tmp, 0o755)
  replaceFile(tmp, file)
}

/** @param {string} file @param {BufferEncoding} encoding @returns {string | null} null: there is no such file */
function readOrNull(file, encoding) {
  try {
    return readFileSync(file, encoding)
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    throw error
  }
}

/** Something has this name, also a link that leads nowhere. @param {string} path */
export function isTaken(path) {
  try {
    lstatSync(path)
    return true
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return false
    throw error
  }
}

/** Shell files are edited byte for byte: this encoding gives back every byte it read, whatever the file is written in. */
export const BYTES = 'latin1'

/** `[ -f file ]`, as install.sh asks. @param {string} file */
export const isFile = file => existsSync(file) && statSync(file).isFile()

/**
 * Take Kovo's blocks out of the text of a shell file, each with the empty line the installer put before it. `out_of_order`: a mark
 * without its other one, so nobody can tell which lines are Kovo's, and the file has to stay as it is. install.sh has the same
 * rule (`kovo_lines`).
 * @param {string} text
 * @returns {{ kind: 'in_order', rest: string, atTop: boolean } | { kind: 'out_of_order' }} `atTop`: a block is the first thing in it
 */
export function withoutPathBlocks(text) {
  const lines = text.split(/(?<=\n)/)
  /** @type {string[]} */
  const rest = []
  let [inBlock, atTop] = [false, false]
  for (const [i, line] of lines.entries()) {
    const mark = line.replace(/^[ \t\r]+|[ \t\r\n]+$/g, '')
    if (mark === MARK_BEGIN) {
      if (inBlock) return { kind: 'out_of_order' }
      if (lines[i - 1] === '\n') rest.pop()
      inBlock = true
      atTop ||= rest.length === 0
    } else if (mark === MARK_END) {
      if (!inBlock) return { kind: 'out_of_order' }
      inBlock = false
    } else if (!inBlock) rest.push(line)
  }
  return inBlock ? { kind: 'out_of_order' } : { kind: 'in_order', rest: rest.join(''), atTop }
}

/**
 * Give a shell file that is there a new text ({@link BYTES}) in one step: whoever reads it, and a computer that stops, has the old
 * one or the new one. It keeps its rights and its owner, and a link to it stays a link.
 * @param {string} file @param {string} text
 */
export function replaceShellFile(file, text) {
  const target = realpathSync(file)
  // The rename below would also replace a file that the user made read-only.
  accessSync(target, constants.W_OK)
  const { uid, gid } = statSync(target)
  const tmp = join(dirname(target), `.kovo-${randomUUID()}`)
  try {
    copyFileSync(target, tmp, constants.COPYFILE_EXCL)
    writeFileSync(tmp, text, { encoding: BYTES, flush: true })
    const copy = statSync(tmp)
    if (copy.uid !== uid || copy.gid !== gid) chownSync(tmp, uid, gid)
    renameSync(tmp, target)
  } finally {
    rmSync(tmp, { force: true })
  }
}

/**
 * The shell files that get the PATH block, for the user's login shell and the shells whose files are there: the same ones, in
 * the same order, as install.sh. A `first` block goes to the top: most `.bashrc` files return early in a shell that is not
 * interactive, as an agent's is.
 * @param {{ platform: string, homedir: string, env: Record<string, string | undefined> }} ctx
 * @returns {{ file: string, line: string, first: boolean }[]}
 */
function shellFiles(ctx) {
  const line = 'export PATH="$HOME/.kovo/bin:$PATH"'
  const shell = basename(ctx.env.SHELL || 'sh')
  const at = (/** @type {string[]} */ ...names) => join(ctx.homedir, ...names)
  const zsh = (/** @type {string} */ name) => join(ctx.env.ZDOTDIR || ctx.homedir, name)
  const files = [{ file: at('.profile'), line, first: false }]
  if (isFile(at('.bash_profile')) || (shell === 'bash' && ctx.platform === 'darwin'))
    files.push({ file: at('.bash_profile'), line, first: false })
  if (shell === 'bash' || isFile(at('.bashrc'))) files.push({ file: at('.bashrc'), line, first: true })
  if (shell === 'zsh' || isFile(zsh('.zshrc')) || isFile(zsh('.zprofile')))
    files.push({ file: zsh('.zprofile'), line, first: false }, { file: zsh('.zshrc'), line, first: false })
  if (shell === 'fish')
    files.push({ file: at('.config', 'fish', 'conf.d', 'kovo.fish'), line: 'fish_add_path -g "$HOME/.kovo/bin"', first: false })
  return files
}

/**
 * Put the block into one shell file.
 * @param {{ file: string, line: string, first: boolean }} target @param {string} kovoDir
 * @returns {'added' | 'there' | 'marks_out_of_order'} `marks_out_of_order`: the file stays as it is
 */
function addBlock({ file, line, first }, kovoDir) {
  const block = `${MARK_BEGIN}\n${line}\n${MARK_END}\n`
  const text = readOrNull(file, BYTES)
  if (text === null) {
    mkdirSync(dirname(file), { recursive: true })
    // `kovo uninstall` deletes a file Kovo made when nothing else is in it.
    if (!isTaken(file)) appendFileSync(join(kovoDir, 'created-rc-files'), `${file}\n`)
    appendFileSync(file, block, BYTES)
    return 'added'
  }
  const found = withoutPathBlocks(text)
  if (found.kind === 'out_of_order') return 'marks_out_of_order'
  if (first ? found.atTop : found.rest !== text) return 'there'
  replaceShellFile(file, first ? `${block}${found.rest}` : `${text}${text === '' ? '' : '\n'}${block}`)
  return 'added'
}

/**
 * @typedef {{ kind: 'marks_out_of_order', file: string, line: string } | { kind: 'not_changed', file: string, line: string }
 *   | { kind: 'windows_path' }} NotOnPath a place that should put `kovo` on the PATH of new terminals and does not. `line`: what
 *   the user can put into the file; `not_changed`: it cannot be read or written
 */

/**
 * Put `~/.kovo/bin` on the PATH of new terminals. A file that cannot be changed (a home manager's, for example) does not stop the
 * install: Kovo works by its full path.
 * @param {object} ctx CLI context @param {string} kovoDir @param {(file: string, change: 'added' | 'there') => void} [onFile] called
 *   for each shell file that has the block now @returns {Promise<NotOnPath[]>} where it did not work
 */
export async function addToPath(ctx, kovoDir, onFile = () => {}) {
  if (ctx.platform === 'win32') return (await addToWindowsPath(ctx, join(kovoDir, 'bin'))) ? [] : [{ kind: 'windows_path' }]
  /** @type {NotOnPath[]} */
  const failed = []
  for (const target of shellFiles(ctx)) {
    const { file, line } = target
    try {
      const change = addBlock(target, kovoDir)
      if (change === 'marks_out_of_order') failed.push({ kind: change, file, line })
      else onFile(file, change)
    } catch (error) {
      ctx.err(`[kovo] ${String(/** @type {any} */ (error)?.message ?? error)}`)
      failed.push({ kind: 'not_changed', file, line })
    }
  }
  return failed
}

/** @param {object} ctx @param {string} binDir @returns {Promise<boolean>} */
async function addToWindowsPath(ctx, binDir) {
  const change = await addToUserPath(ctx, binDir)
  if (change.kind === 'failed') ctx.err(`[kovo] ${change.reason}`)
  return change.kind !== 'failed'
}
