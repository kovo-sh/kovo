// `npx @kovo-sh/cli setup` installs Kovo for good. npm's cache, where npx runs a CLI, can be emptied at any time, and everything
// setup leaves behind (its answers, the logon task on Windows, background jobs) needs a Kovo that stays. So the package that is
// running is copied to where the installers put a release, and that copy does the setup: a process of its own, so every path
// Kovo records from it is one that stays. The copy may also be a Kovo that was there before and is kept; its answer is an
// envelope of any version, so what npx did is added to it here.
//
// The other commands that start or move the server go the same way when there is a Kovo in `~/.kovo/cli` ({@link installedDoes}): a newer
// server can change the database to a form that an older Kovo left behind cannot open.
//
// `bin/install.mjs` puts Kovo in place with the same code, for an installer that has Node.js and the package already
// ({@link installForScript}). install/install.sh does not call it yet: it can only when a release has that file, and until then it
// does this part itself.
import { spawn } from 'node:child_process'
import {
  chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync,
} from 'node:fs'
import { constants } from 'node:os'
import { delimiter, dirname, join, win32 } from 'node:path'
import { pathToFileURL } from 'node:url'
import { emitAgentEnvelope } from './agent-envelope.mjs'
import { guideFor, hasGuide } from './guide.mjs'
import { reinstallCommand } from './install-behind.mjs'
import { addToPath, isTaken, launcherFile, writeLauncher } from './install-layout.mjs'
import { npmProgram } from './npm-program.mjs'
import { MUST_LAND_MS, retryWhileOpen } from './private-file.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { takeTurn } from './setup-lock.mjs'
import { remediation } from './setup-recovery.mjs'
import { compareReleaseTags } from './stack-release.mjs'
import { fullPathKovo, kovoCommand, MARK_BEGIN, MARK_END } from './user-command.mjs'
import { assertNever, CliError, createContext } from './util.mjs'
import { CLI_VERSION, compareVersions, docsAddress, INSTALL_DIR, installSource, isNpxRun, MIN_NODE_VERSION } from './version.mjs'

/**
 * @typedef {{ kind: 'none' } | { kind: 'release', version: string } | { kind: 'git', ref: string, commit: string | null }
 *   | { kind: 'damaged' }} Present
 *   the Kovo in `~/.kovo/cli`; `none` also when its main files are missing; `damaged`: its package.json is cut short, so nobody can say
 *   whether it is a newer one
 * @typedef {{ kind: 'installed', version: string }
 *   | { kind: 'updated', version: string, from: string }
 *   | { kind: 'repaired', version: string }
 *   | { kind: 'unchanged', version: string }
 *   | { kind: 'kept_newer', version: string, offered: string }
 *   | { kind: 'kept_git', ref: string, commit: string | null, offered: string }} Done what this call did with `~/.kovo/cli`
 * @typedef {{ kind: 'usable', path: string, saved: string } | { kind: 'none' }} NodeChoice `path`: runs the setup;
 *   `saved`: for the launcher, '' when this call's Node.js will not stay or is too old
 * @typedef {import('./install-layout.mjs').NotOnPath} NotOnPath
 * @typedef {{ kind: 'there' } | { kind: 'missing', file: string, fix: string }} LauncherState `fix`: the command that puts it back
 * @typedef {{ kind: 'ready', done: Done, node: string, notOnPath: NotOnPath[], launcher: LauncherState } | { kind: 'no_node' }} Install
 */

/** Without these a folder is no Kovo: what the installers check. */
const MAIN_FILES = Object.freeze(['package.json', join('bin', 'kovo.mjs'), join('src', 'cli.mjs')])

/** What the package in `cliDir` says of its version; null: its package.json is damaged, say by a power cut. @param {string} cliDir */
function packageVersion(cliDir) {
  const text = readFileSync(join(cliDir, 'package.json'), 'utf8')
  try {
    return String(JSON.parse(text).version)
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

/** @param {string} cliDir @returns {Present} */
function presentKovo(cliDir) {
  if (!MAIN_FILES.every(file => existsSync(join(cliDir, file)))) return { kind: 'none' }
  const version = packageVersion(cliDir)
  if (version === null) return { kind: 'damaged' }
  const source = installSource(cliDir)
  if (source.kind === 'installed') return { kind: 'git', ref: source.ref, commit: source.commit }
  return { kind: 'release', version }
}

/** Every file under `dir`, relative to it. @param {string} dir @param {string} [under] @returns {string[]} */
function filesOf(dir, under = '') {
  return readdirSync(join(dir, under), { withFileTypes: true }).flatMap(entry => {
    const path = join(under, entry.name)
    if (entry.isDirectory()) return filesOf(dir, path)
    if (!entry.isFile()) throw new CliError(`Kovo's own package is damaged: ${join(dir, path)} is not a file.`)
    return [path]
  })
}

/** Whether `copy` has every file of `from`, unchanged. @param {string} from @param {string} copy */
const isWhole = (from, copy) =>
  filesOf(from).every(file => existsSync(join(copy, file)) && readFileSync(join(from, file)).equals(readFileSync(join(copy, file))))

/**
 * Put a copy of the package `from` in the place of `cliDir`. The copy is complete before the old one goes, and a swap that fails
 * puts the old one back. When that fails too, the old one stays where it is: it is the only one.
 * @param {string} from @param {string} kovoDir @param {string} cliDir
 */
function placeCopy(from, kovoDir, cliDir) {
  // A folder of its own each time: an earlier one can hold the only copy of a Kovo.
  const stage = mkdtempSync(join(kovoDir, '.install-tmp.'))
  const [next, old] = [join(stage, 'cli'), join(stage, 'old')]
  let holdsOnlyCopy = false
  try {
    for (const file of filesOf(from)) {
      // The mode of the package's folders, also where the umask would leave them open to a group.
      mkdirSync(dirname(join(next, file)), { recursive: true, mode: 0o755 })
      copyFileSync(join(from, file), join(next, file))
    }
    const replaces = isTaken(cliDir)
    try {
      if (replaces) retryWhileOpen(() => renameSync(cliDir, old))
      retryWhileOpen(() => renameSync(next, cliDir))
    } catch (error) {
      const why = `Kovo could not replace ${cliDir}: ${/** @type {any} */ (error)?.message ?? error}.`
      if (replaces && !isTaken(cliDir)) {
        try {
          retryWhileOpen(() => renameSync(old, cliDir), undefined, MUST_LAND_MS)
        } catch (again) {
          holdsOnlyCopy = true
          throw new CliError(`${why} It could not put the old one back either: ${/** @type {any} */ (again)?.message ?? again}. ` +
            `The old Kovo is kept in ${old}, and the \`kovo\` command does not work until this is solved.`, {
            hint: 'Your setup and data are kept. Close other Kovo commands that still run, then run the same line again: it installs ' +
              `Kovo ${CLI_VERSION}. To go back to the old Kovo instead, move ${old} to ${cliDir}.`,
          })
        }
      }
      throw new CliError(why, {
        hint: 'Nothing was changed. Close other Kovo commands that still run, then run the same line again.',
      })
    }
  } finally {
    if (!holdsOnlyCopy) rmSync(stage, { recursive: true, force: true, maxRetries: 3 })
  }
}

const privateNode = (/** @type {string} */ platform, /** @type {string} */ kovoDir) =>
  platform === 'win32' ? join(kovoDir, 'runtime', 'node', 'node.exe') : join(kovoDir, 'runtime', 'node', 'bin', 'node')

/**
 * The Node.js for a Kovo that needs `min`: the one of Kovo's own that an installer downloaded, else the one npx runs on. The
 * path of the latter is the real one: a version manager's link can lead to another version later, or be gone with the terminal
 * (fnm on Windows). When that version is removed, the launcher takes the `node` on the PATH.
 * @param {object} ctx CLI context @param {string} kovoDir @param {string} min @returns {Promise<NodeChoice>}
 */
async function chooseNode(ctx, kovoDir, min) {
  const real = realpathSync.native(ctx.nodeExecPath)
  const fits = compareVersions(ctx.nodeVersion, min) >= 0
  const saved = fits && !isNpxRun(real) ? real : ''
  const own = privateNode(ctx.platform, kovoDir)
  if (existsSync(own)) {
    const { code, stdout } = await ctx.runner(own, ['-p', 'process.versions.node'])
    if (code === 0 && compareVersions(stdout.trim(), min) >= 0) return { kind: 'usable', path: own, saved }
  }
  return fits ? { kind: 'usable', path: real, saved } : { kind: 'none' }
}

/** The Node.js a Kovo needs, from its own package.json. @param {string} cliDir */
function minNodeOf(cliDir) {
  const { engines } = JSON.parse(readFileSync(join(cliDir, 'package.json'), 'utf8'))
  return /^>=(\d+\.\d+\.\d+)$/.exec(String(engines?.node))?.[1] ?? MIN_NODE_VERSION
}

/** What to do about the Kovo that is there. @param {object} ctx CLI context @param {string} cliDir @returns {Done} */
function plan(ctx, cliDir) {
  const present = presentKovo(cliDir)
  switch (present.kind) {
    case 'none':
      return { kind: 'installed', version: CLI_VERSION }
    case 'git':
      return { ...present, kind: 'kept_git', offered: CLI_VERSION }
    case 'damaged': {
      const source = installSource(cliDir)
      const command = reinstallCommand(ctx, source.kind === 'installed' ? source.ref : CLI_VERSION.includes('-') ? `v${CLI_VERSION}` : null)
      throw new CliError(`The Kovo in ${cliDir} is damaged: its package.json cannot be read. Nothing was changed. Install it again with ` +
        `\`${command}\`; your setup and data are kept.`, {
        remediation: [{ code: 'next_step', message: 'Install Kovo again', command }],
      })
    }
    case 'release': {
      const { version } = present
      const order = compareReleaseTags(version, CLI_VERSION)
      if (order > 0) return { kind: 'kept_newer', version, offered: CLI_VERSION }
      if (order < 0) return { kind: 'updated', version: CLI_VERSION, from: version }
      return { kind: isWhole(INSTALL_DIR, cliDir) ? 'unchanged' : 'repaired', version }
    }
    default:
      return assertNever(present, 'installed Kovo')
  }
}

/** Whether there is a launcher that this computer can run. @param {object} ctx @param {string} binDir */
function hasLauncher(ctx, binDir) {
  const stat = statSync(launcherFile(ctx, binDir), { throwIfNoEntry: false })
  return stat !== undefined && stat.isFile() && (ctx.platform === 'win32' || (stat.mode & 0o100) !== 0)
}

/**
 * The launcher of a Kovo that is kept. Each version has its own, so a missing one is written by the kept Kovo's own code. An
 * install from git gets it from its installer only: the launcher names the ref.
 * @param {object} ctx CLI context @param {string} binDir @param {string} cliDir
 * @param {Extract<Done, { kind: 'kept_newer' | 'kept_git' }>} done @param {string} systemNode @returns {Promise<LauncherState>}
 */
async function keptLauncher(ctx, binDir, cliDir, done, systemNode) {
  if (hasLauncher(ctx, binDir)) return { kind: 'there' }
  if (done.kind === 'kept_newer') {
    try {
      const layout = await import(pathToFileURL(join(cliDir, 'src', 'install-layout.mjs')).href)
      mkdirSync(binDir, { recursive: true })
      layout.writeLauncher(ctx, binDir, { systemNode, version: done.version })
    } catch (error) {
      ctx.err(`[kovo] ${String(/** @type {any} */ (error)?.message ?? error)}`)
    }
    if (hasLauncher(ctx, binDir)) return { kind: 'there' }
  }
  const ref = done.kind === 'kept_git' ? done.ref : done.version.includes('-') ? `v${done.version}` : null
  return { kind: 'missing', file: launcherFile(ctx, binDir), fix: reinstallCommand(ctx, ref) }
}

/**
 * Install the running package into `kovoDir`, or keep what is there.
 * @param {object} ctx CLI context @param {string} kovoDir @param {string} cliDir @returns {Promise<Install>}
 */
async function install(ctx, kovoDir, cliDir) {
  const done = plan(ctx, cliDir)
  const kept = done.kind === 'kept_newer' || done.kind === 'kept_git'
  const node = await chooseNode(ctx, kovoDir, kept ? minNodeOf(cliDir) : MIN_NODE_VERSION)
  if (node.kind === 'none') return { kind: 'no_node' }
  const binDir = join(kovoDir, 'bin')
  if (kept) {
    const launcher = await keptLauncher(ctx, binDir, cliDir, done, node.saved)
    return { kind: 'ready', done, node: node.path, notOnPath: await addToPath(ctx, kovoDir), launcher }
  }

  putInPlace(ctx, kovoDir, { systemNode: node.saved, version: CLI_VERSION }, node.path === privateNode(ctx.platform, kovoDir), () => {
    if (done.kind !== 'unchanged') placeCopy(INSTALL_DIR, kovoDir, cliDir)
  })
  return { kind: 'ready', done, node: node.path, notOnPath: await addToPath(ctx, kovoDir), launcher: { kind: 'there' } }
}

/**
 * The files of an install, in an order in which `kovo` works after each step.
 * @param {object} ctx @param {string} kovoDir @param {import('./install-layout.mjs').Launcher} launcher
 * @param {boolean} ownNode whether this Kovo runs on a Node.js of its own @param {() => void} placeFiles
 */
function putInPlace(ctx, kovoDir, launcher, ownNode, placeFiles) {
  const binDir = join(kovoDir, 'bin')
  chmodSync(kovoDir, 0o700)
  for (const dir of [binDir, join(kovoDir, 'runtime')]) mkdirSync(dir, { recursive: true })
  placeFiles()
  writeLauncher(ctx, binDir, launcher)
  // The launcher prefers Kovo's own Node.js, so one that this Kovo does not run on has to go.
  if (!ownNode) rmSync(join(kovoDir, 'runtime', 'node'), { recursive: true, force: true })
}

/**
 * Move the Node.js in the folder `from` to `~/.kovo/runtime/node`, then do `rest`. When that fails, the one from before comes back;
 * else it stays at `<from>.before`, among the downloads that the caller removes.
 * @param {string} from @param {string} kovoDir @param {() => void} rest
 */
function withOwnNode(from, kovoDir, rest) {
  const place = join(kovoDir, 'runtime', 'node')
  const before = `${from}.before`
  const replaces = isTaken(place)
  if (replaces) renameSync(place, before)
  try {
    renameSync(from, place)
    rest()
  } catch (error) {
    if (isTaken(place)) renameSync(place, from)
    if (replaces) renameSync(before, place)
    throw error
  }
}

/** The two forms of `bin/install.mjs`. @param {string[]} argv @returns {{ kind: 'system' | 'own', path: string }} */
function scriptNode([option, path]) {
  if (path && option === '--system-node') return { kind: 'system', path }
  if (path && option === '--own-node') return { kind: 'own', path }
  throw new CliError('bin/install.mjs is a part of the Kovo installer. To install Kovo yourself, run `npx @kovo-sh/cli setup`.')
}

/**
 * What `bin/install.mjs` does: put the running package in place, whatever Kovo was there before. The installer script that calls it
 * has downloaded and checked the package, and removes its downloads and starts the setup afterwards.
 * @param {string[]} argv @param {object} [ctx] CLI context @returns {Promise<number>} the exit code
 */
export async function installForScript(argv, ctx = createContext()) {
  const say = (/** @type {string} */ text) => ctx.err(`kovo-install: ${text}`)
  // A signal waits until the files are in place; the script, which gets it too, stops then.
  const signals = /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])
  const wait = () => {}
  try {
    const node = scriptNode(argv)
    const kovoDir = join(ctx.homedir, '.kovo')
    const cliDir = join(kovoDir, 'cli')
    const source = installSource()
    const systemNode = node.kind === 'system' ? node.path : ''
    const launcher = source.kind === 'installed' ? { systemNode, ref: source.ref } : { systemNode, version: CLI_VERSION }
    const endTurn = await takeTurn(join(kovoDir, 'run', 'install.lock'), ctx.sleep, () => {})
    for (const signal of signals) process.on(signal, wait)
    let notOnPath
    try {
      const placeCli = () => placeCopy(INSTALL_DIR, kovoDir, cliDir)
      const placeFiles = node.kind === 'own' ? () => withOwnNode(node.path, kovoDir, placeCli) : placeCli
      putInPlace(ctx, kovoDir, launcher, node.kind === 'own', placeFiles)
      // Also when its text was right already.
      chmodSync(launcherFile(ctx, join(kovoDir, 'bin')), 0o755)
      notOnPath = await addToPath(ctx, kovoDir, (file, change) => say(change === 'added'
        ? `added ~/.kovo/bin to PATH in ${file}`
        : `${file} has the Kovo PATH entry of an earlier install (left unchanged)`))
    } finally {
      endTurn()
    }
    sayInstalled(ctx, say, node.kind, source, notOnPath)
    return 0
  } catch (error) {
    const { message, hint } = /** @type {any} */ (error)
    say(`error: ${message ?? error}${hint ? ` ${hint}` : ''}`)
    return 1
  } finally {
    for (const signal of signals) process.off(signal, wait)
  }
}

/**
 * What the user and their agent read at the end of an install by script.
 * @param {object} ctx CLI context @param {(text: string) => void} say @param {'system' | 'own'} node
 * @param {import('./version.mjs').InstallSource} source @param {NotOnPath[]} notOnPath
 */
function sayInstalled(ctx, say, node, source, notOnPath) {
  const kovoDir = join(ctx.homedir, '.kovo')
  const binDir = join(kovoDir, 'bin')
  if (notOnPath.length > 0) {
    say(`warning: Kovo is not on the PATH of every new terminal. To have it there, ${byHandText(binDir, notOnPath)}`)
  }
  const label = source.kind === 'installed' ? gitLabel(source) : `@kovo-sh/cli@${CLI_VERSION}`
  const version = process.versions.node
  say(node === 'system'
    ? `installed Kovo CLI (${label}) into ${kovoDir}, running on your Node.js v${version}`
    : `installed Kovo CLI (${label}) with Node.js v${version} into ${kovoDir}`)
  if (hasGuide(join(kovoDir, 'cli'))) {
    say('coding agents: go on with the guide of this Kovo, unless you have read it already (then do not open it again):')
    say('    ~/.kovo/bin/kovo guide')
  } else {
    say('coding agents: go on with the guide for this version:')
    say(`    ${docsAddress('llms-install', source)}`)
  }
  say('to use kovo in this terminal right now, run:')
  say('    export PATH="$HOME/.kovo/bin:$PATH"')
  if (notOnPath.length === 0) say('(new terminals know it)')
  say(`kovo is installed at: ${launcherFile(ctx, binDir)} (agents and scripts can call that absolute path right away)`)
}

/** @param {{ ref: string, commit: string | null }} source an old installer recorded no commit */
const gitLabel = ({ ref, commit }) => (commit === null ? ref : `${ref} @ ${commit.slice(0, 12)}`)

/** What this call did, for the user. Null: nothing. @param {object} ctx @param {Done} done @returns {string | null} */
function doneText(ctx, done) {
  switch (done.kind) {
    case 'installed':
      return `Kovo ${done.version} is now installed in ~/.kovo, so it no longer needs npx.`
    case 'updated':
      return `Kovo in ~/.kovo went from ${done.from} to ${done.version}. Your setup and data are kept.`
    case 'repaired':
      return `Kovo ${done.version} in ~/.kovo had missing or changed files, so it was installed again. Your setup and data are kept.`
    case 'unchanged':
      return null
    case 'kept_newer':
      return `Kovo ${done.version} is already installed in ~/.kovo and is newer than the ${done.offered} that npx ran, so it was kept ` +
        `and did this itself. To go back to ${done.offered}, run \`kovo uninstall\` (it keeps your data), then ` +
        `\`${npmProgram(ctx, 'npx')} @kovo-sh/cli@${done.offered} setup\`.`
    case 'kept_git': {
      const release = done.offered.includes('-') ? `v${done.offered}` : null
      return `The Kovo in ~/.kovo was installed from git (${gitLabel(done)}), so it was kept and did this itself, not the ` +
        `${done.offered} that npx ran. To replace it with ${release ?? 'the newest release'}: \`${reinstallCommand(ctx, release)}\``
    }
    default:
      return assertNever(done, 'install result')
  }
}

/** Whether this terminal finds the installed `kovo` by its name. @param {object} ctx @param {string} binDir */
function onPath(ctx, binDir) {
  const same = (/** @type {string} */ dir) =>
    ctx.platform === 'win32' ? win32.relative(dir, binDir) === '' : dir.replace(/\/+$/, '') === binDir
  return pathOf(ctx.env).value.split(delimiter).filter(Boolean).some(same)
}

/** @param {Record<string, string | undefined>} env */
function pathOf(env) {
  const key = Object.keys(env).find(name => (process.platform === 'win32' ? name.toUpperCase() : name) === 'PATH') ?? 'PATH'
  return { key, value: env[key] ?? '' }
}

/** What the user can do about the places that do not have `kovo` on the PATH. @param {string} binDir @param {NotOnPath[]} notOnPath */
function byHandText(binDir, notOnPath) {
  /** @type {Map<string, string[]>} */
  const filesOfLine = new Map()
  /** @type {string[]} */
  const [broken, steps] = [[], []]
  for (const place of notOnPath) {
    switch (place.kind) {
      case 'windows_path':
        steps.push(`add ${binDir} to the PATH yourself`)
        break
      case 'marks_out_of_order':
        broken.push(place.file)
      // falls through
      case 'not_changed':
        filesOfLine.set(place.line, [...(filesOfLine.get(place.line) ?? []), place.file])
        break
      default:
        assertNever(place, 'place without kovo on the PATH')
    }
  }
  for (const [line, files] of filesOfLine) steps.push(`put the line \`${line}\` at the top of ${files.join(' and ')} yourself`)
  const why = broken.length === 0
    ? ''
    : ` The Kovo marks (\`${MARK_BEGIN}\` and \`${MARK_END}\`) in ${broken.join(' and ')} are not in order, so nothing was changed there.`
  return `${steps.join(', and ')}.${why}`
}

/**
 * How to call Kovo from here on. Null: by its name.
 * @param {object} ctx @param {string} binDir @param {NotOnPath[]} notOnPath @param {LauncherState} launcher
 */
function callText(ctx, binDir, notOnPath, launcher) {
  const full = fullPathKovo(ctx)
  const missing = launcher.kind === 'there'
    ? ''
    : `The \`kovo\` command of this Kovo is missing (${launcher.file}). First put it back with \`${launcher.fix}\`: your setup and ` +
      'data are kept. '
  if (notOnPath.length > 0) {
    const places = notOnPath.map(place => (place.kind === 'windows_path' ? 'the user PATH of Windows' : place.file))
    return `${missing}Kovo could not put itself on the PATH (${places.join(', ')}): run every \`kovo\` command as \`${full}\`, or ` +
      byHandText(binDir, notOnPath)
  }
  if (onPath(ctx, binDir)) return missing.trimEnd() || null
  return `${missing}This terminal does not know the \`kovo\` command yet: run every \`kovo\` command here as \`${full}\`. New terminals ` +
    'know it.'
}

/**
 * The environment without the folders npx put in front of the PATH (npm's cache, and `node_modules/.bin` of the current folder
 * and all above it): a background job must not find its programs there. npm's own folder is the last of them.
 * @param {Record<string, string | undefined>} env
 */
function withoutNpxPath(env) {
  const { key, value } = pathOf(env)
  const dirs = value.split(delimiter)
  return { ...env, [key]: dirs.slice(dirs.findLastIndex(dir => /[\\/]node-gyp-bin$/.test(dir)) + 1).join(delimiter) }
}

/**
 * Run the command of this call with the installed Kovo, in this terminal.
 * @param {object} ctx @param {string} node @param {string} cliDir @param {string[]} argv the command and its options @param {boolean} json
 * @returns {Promise<{ code: number, stdout: string }>} `stdout`: only with `json`; else the user has seen it
 */
function runInstalled(ctx, node, cliDir, argv, json) {
  return new Promise((resolve, reject) => {
    const child = spawn(node, [join(cliDir, 'bin', 'kovo.mjs'), ...argv], {
      env: withoutNpxPath(ctx.env),
      stdio: ['inherit', json ? 'pipe' : 'inherit', 'inherit'],
    })
    let stdout = ''
    child.stdout?.setEncoding('utf8').on('data', text => (stdout += text))
    // The command decides how it ends, and this process waits for it. On Windows the console tells both.
    const forward = (/** @type {NodeJS.Signals} */ signal) => void (process.platform !== 'win32' && child.kill(signal))
    const signals = /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])
    for (const signal of signals) process.on(signal, forward)
    const end = () => signals.forEach(signal => process.off(signal, forward))
    child.on('error', error => {
      end()
      reject(new CliError(`Kovo is installed, but it did not start: ${error.message}`))
    })
    child.on('close', (code, signal) => {
      end()
      resolve({ code: code ?? 128 + (signal === null ? 0 : constants.signals[signal]), stdout })
    })
  })
}

/**
 * The answer of the installed Kovo, with what this call did, and with commands that run in this terminal.
 * @param {any} envelope @param {{ cli: object, note: string | null, call: string, guide: boolean }} added `call`: how to call
 *   `kovo` here; `guide`: the installed Kovo has a `kovo guide` (an older one that was kept names an address itself)
 */
function withInstall(envelope, { cli, note, call, guide }) {
  const runnable = (/** @type {unknown} */ command) =>
    typeof command === 'string' && command.startsWith('kovo ') ? `${call}${command.slice('kovo'.length)}` : command
  const { next } = envelope.data
  return {
    ...envelope,
    data: {
      ...envelope.data,
      ...(next?.command === undefined ? {} : { next: { ...next, command: runnable(next.command) } }),
      ...(guide ? { guide: guideFor(call) } : {}),
      cli,
    },
    warnings: [...(note === null ? [] : [{ code: 'npx_setup', message: note }]), ...envelope.warnings],
    remediation: envelope.remediation.map((/** @type {any} */ fix) => ({ ...fix, command: runnable(fix.command) })),
  }
}

/** The one envelope a `--json` call printed. Null: it printed something else. @param {string} stdout */
function parseEnvelope(stdout) {
  try {
    const envelope = JSON.parse(stdout)
    return Array.isArray(envelope?.warnings) && Array.isArray(envelope.remediation) && envelope.data ? envelope : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

/**
 * Refuse to move the server behind the back of a Kovo from `npm install -g`, which npx cannot update. npm tells where its own global
 * packages are; one that another npm or program installed is not seen.
 * @param {object} ctx CLI context @param {string[]} argv
 */
function refuseOtherGlobal(ctx, argv) {
  const prefix = ctx.env.npm_config_global_prefix
  if (!prefix) return
  const global = presentKovo(join(prefix, ...(ctx.platform === 'win32' ? [] : ['lib']), 'node_modules', '@kovo-sh', 'cli'))
  if (global.kind !== 'release' || global.version === CLI_VERSION) return
  const again = kovoCommand(argv, ctx)
  const isNewer = compareReleaseTags(global.version, CLI_VERSION) > 0
  const update = `${npmProgram(ctx, 'npm')} install -g @kovo-sh/cli@${CLI_VERSION}`
  const how = isNewer ? `Use the installed one, which is newer: \`${again}\`` : `Update it with \`${update}\`, then run \`${again}\``
  throw new CliError(`Kovo ${global.version} is installed with npm, and npx runs ${CLI_VERSION}: it cannot update the installed one, whose ` +
    `server has to be of the same version. Nothing was changed. ${how}.`, {
    remediation: [{ code: 'next_step', message: `${isNewer ? 'Use' : 'Update'} the installed Kovo`, command: isNewer ? again : update }],
  })
}

/**
 * A command that starts or moves the server, for a CLI that npx runs. `setup` installs Kovo first; for the others a Kovo in
 * `~/.kovo/cli` is updated in the same way, or kept. Then the installed one does the command, so that it and its server are of one version.
 * The update comes first: a command that then stops, as for a running scan, leaves what an installer leaves, a newer Kovo beside the server
 * of before. The same command again, by npx or by the installed one, goes on.
 * @param {object} ctx CLI context @param {{ json?: boolean }} flags @param {string} command its name @param {string[]} argv as typed
 * @returns {Promise<number | null>} the exit code; null: no Kovo is installed, so the one that npx runs does it
 */
export function installedDoes(ctx, flags, command, argv) {
  return onboardingCommand(ctx, flags, command, async emit => {
    const isSetup = command === 'setup'
    const kovoDir = join(ctx.homedir, '.kovo')
    const cliDir = join(kovoDir, 'cli')
    // An update that was cut off while it replaced the folder leaves only the launcher: that Kovo is installed again.
    const isInstalled = [cliDir, launcherFile(ctx, join(kovoDir, 'bin'))].some(isTaken)
    if (!isSetup && !isInstalled) {
      refuseOtherGlobal(ctx, argv)
      return null
    }
    // Files of root in the home folder would stop every later command of the user.
    if (process.getuid?.() === 0) {
      throw new CliError('Kovo is installed for one user, never for root.', { hint: 'Run the same line as your normal user, without sudo.' })
    }
    const endTurn = await takeTurn(join(kovoDir, 'run', 'install.lock'), ctx.sleep, () => {})
    let result
    try {
      result = await install(ctx, kovoDir, cliDir)
    } finally {
      endTurn()
    }
    if (result.kind === 'no_node') {
      const installer = reinstallCommand(ctx, CLI_VERSION.includes('-') ? `v${CLI_VERSION}` : null)
      const why = `Kovo needs Node.js ${MIN_NODE_VERSION} or newer, and npx runs on ${ctx.nodeVersion}. Nothing was installed.`
      return emit('env_missing', why, {}, [remediation('Run the Kovo installer: it brings its own Node.js', installer)])
    }
    const { done, node, notOnPath, launcher } = result
    const did = doneText(ctx, done)
    const how = callText(ctx, join(kovoDir, 'bin'), notOnPath, launcher)
    if (!flags.json) {
      if (did !== null) ctx.err(`[kovo] ${did}`)
      const { code } = await runInstalled(ctx, node, cliDir, argv, false)
      if (how !== null) ctx.err(`[kovo] ${how}`)
      return code
    }
    const { code, stdout } = await runInstalled(ctx, node, cliDir, argv, true)
    const envelope = parseEnvelope(stdout)
    if (envelope === null) {
      ctx.write(stdout)
      return code
    }
    const note = [did, how].filter(text => text !== null).join(' ') || null
    const call = how === null ? 'kovo' : fullPathKovo(ctx)
    const added = { cli: { ...done, command: call }, note, call, guide: isSetup && hasGuide(cliDir) }
    emitAgentEnvelope(withInstall(envelope, added), { write: ctx.write })
    return code
  })
}
