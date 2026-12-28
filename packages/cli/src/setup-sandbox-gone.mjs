// A finished sandbox step whose sandbox the engine start reports as missing. "Missing" only says that no engine answered
// and none could be started, which is also what a stopped Docker Desktop or a WSL that hangs looks like. So before setup
// installs anything again, this module looks for what is left: only positive proof that the sandbox is gone opens the
// steps again (the normal install then runs), and anything it finds, or cannot find out, leaves the sandbox alone.
import { accessSync, constants, lstatSync, readFileSync, rmSync, statSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { join, relative, sep } from 'node:path'
import { sessionPath } from './rpc.mjs'
import { runtimeCommandContext, runWindowsPowerShell } from './runtime/index.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { forgetRestart, mayAskRestart } from './runtime/linux-restart.mjs'
import { vmPaths } from './runtime/linux-vm.mjs'
import { KOVO_ENGINE_SOURCE, macPaths } from './runtime/macos.mjs'
import { DISTRO } from './runtime/windows.mjs'
import { dropRuntimeReady } from './setup-jobs.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { localConnection, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { isPassed, linuxEngine, reopenLostSandbox, saveSetupState } from './setup-state.mjs'
import { recordStartedStack, startedEngine } from './stack-fingerprint.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {{ kind: 'gone', what: string } | { kind: 'programs_gone' } | { kind: 'disk_left' }
 *   | { kind: 'kept', reason: string }} SandboxLeft
 *   `gone`: proven, `what` says so in words that start a sentence. `programs_gone`: the sandbox and its data are there, and
 *   the install only puts Kovo's programs back. `disk_left`: Windows no longer lists the distro Kovo ran in, but its disk is
 *   there, and the install registers that disk again (`runtime/windows.mjs` never imports over one). `kept`: something is there
 *   or could not be checked; `reason` says what to do
 * @typedef {{ kind: 'finished', result: import('./setup-jobs.mjs').RuntimeJobResult } | { kind: 'running', poll: object }} Install
 * @typedef {{ kind: 'reopened', state: SetupState } | { kind: 'repaired' } | { kind: 'installing', poll: object }
 *   | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue | import('./setup-jobs.mjs').JobError }} Recovery
 */

const PROBE_TIMEOUT_MS = 20_000
const AGAIN = 'then run setup again'
const GONE = Object.freeze({ kind: 'gone', what: "Kovo's sandbox is no longer on this computer" })
const PROGRAMS_GONE = Object.freeze({ kind: 'programs_gone' })
const DISK_LEFT = Object.freeze({ kind: 'disk_left' })
const kept = reason => ({ kind: /** @type {const} */ ('kept'), reason })

/**
 * Is `path` (below `base`) there? `unknown` when that cannot be read, or when a link on the way leads nowhere: a folder moved
 * to a drive that is not connected still has its data.
 * @param {string} base @param {string} path @returns {'present' | 'absent' | 'unknown'}
 */
function look(base, path) {
  let at = base
  for (const part of relative(base, path).split(sep)) {
    at = join(at, part)
    try {
      if (lstatSync(at).isSymbolicLink()) statSync(at)
    } catch (error) {
      return error?.code === 'ENOENT' && error.syscall === 'lstat' ? 'absent' : 'unknown'
    }
  }
  return 'present'
}

const unreadable = path => kept(`Kovo could not check whether its sandbox is still in ${path}, so setup installed nothing. ` +
  `If that folder is on a drive that is not connected, connect it, ${AGAIN}.`)

/** The process a Kovo pidfile names still runs, and is still Kovo's (its command line names `mark`). */
function stillRuns(pidfile, mark) {
  try {
    const pid = readFileSync(pidfile, 'utf8').trim()
    return /^\d+$/.test(pid) && readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(mark)
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ESRCH') return false
    throw error
  }
}

const RUNS_WITHOUT_FILES = kept("Files of Kovo's sandbox are gone, but it still runs, so setup installed nothing over it. " +
  `Restart this computer, ${AGAIN}.`)

/**
 * {@link RUNS_WITHOUT_FILES}, unless this Linux computer already restarted because of it: then no restart ends what still runs.
 * @param {object} ctx @param {string} home @param {SandboxLeft} left @returns {Promise<SandboxLeft>}
 */
async function restartOnce(ctx, home, left) {
  if (ctx.platform !== 'linux') return left
  const host = { homedir: ctx.homedir, fs: fsp }
  if (left !== RUNS_WITHOUT_FILES) {
    await forgetRestart(host, 'sandbox-files')
    return left
  }
  if (await mayAskRestart(host, 'sandbox-files')) return left
  return kept(`Files of Kovo's sandbox are gone, but something still answers at ${localConnection(ctx, home).origin}, also after a ` +
    `restart of this computer, so setup installed nothing over it. Find the program that uses this port and stop it, ${AGAIN}.`)
}

/** @param {{ homedir: string }} ctx @returns {SandboxLeft} */
function vmLeft({ homedir }) {
  const p = vmPaths(homedir)
  const disk = look(homedir, p.disk)
  if (disk === 'unknown') return unreadable(p.vm)
  if (disk === 'absent') return stillRuns(p.pidfile, p.disk) ? RUNS_WITHOUT_FILES : GONE
  // The install boots the disk that is there, also when the small files that say what it is are gone: it never makes a disk
  // over one, and keeps one it cannot use under another name (`linux-vm-disk.mjs`). Files it cannot look at may come back.
  return [p.provisioned, p.instance].some(file => look(homedir, file) === 'unknown') ? unreadable(p.vm) : PROGRAMS_GONE
}

function readable(file) {
  try {
    accessSync(file, constants.R_OK)
    return true
  } catch {
    return false
  }
}

/** @param {{ homedir: string }} ctx @returns {SandboxLeft} Kovo's own rootless Docker */
function rootlessLeft({ homedir }) {
  const p = linuxPaths(homedir)
  const [manifest, data] = [look(homedir, p.manifest), look(homedir, p.dataRoot)]
  if (manifest === 'unknown' || data === 'unknown') return unreadable(p.root)
  // Installed, and "missing" all the same: its engine answers, and only a client program (compose, buildx) is not there.
  if (manifest === 'present') return readable(p.manifest) ? PROGRAMS_GONE : unreadable(p.root)
  if (data === 'present') {
    return kept(`Kovo's Docker is no longer installed, but its data is still in ${p.dataRoot}, so setup installed nothing over it. ` +
      `If you do not need that data, delete the folder (this may need administrator rights), ${AGAIN}.`)
  }
  return stillRuns(p.pidfile, p.root) ? RUNS_WITHOUT_FILES : GONE
}

/**
 * Prints `KOVO_DOCKER=none` once it has looked everywhere, else what it found. PATH differs between shells, so the usual
 * folders are searched too. A `docker` that is really podman is no Docker. `$1`: the home folder.
 */
const FIND_DOCKER_SH = `PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin:/snap/bin"
PATH="$PATH:/run/current-system/sw/bin:/opt/homebrew/bin:$1/bin:$1/.local/bin:$1/.docker/bin:$1/.orbstack/bin"
for name in docker dockerd; do
  found=$(command -v "$name") || continue
  case "$("$found" --version 2>&1)" in *[Pp]odman*) continue ;; esac
  echo "KOVO_DOCKER=$found"
  exit 0
done
for app in /opt/docker-desktop /Applications/Docker.app "$1/Applications/Docker.app" /Applications/OrbStack.app; do
  if [ -e "$app" ]; then echo "KOVO_DOCKER=$app"; exit 0; fi
done
echo KOVO_DOCKER=none`

/**
 * The registry is where Windows keeps each user's WSL distros, so it answers also while WSL itself does not. Any error
 * stops the script before its answers. Single quotes only: the script is one command-line argument.
 */
const FIND_SANDBOX_PS = `$ErrorActionPreference = 'Stop'
$names = @()
$lxss = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss'
if (Test-Path -LiteralPath $lxss) { $names = @(Get-ChildItem -LiteralPath $lxss | ForEach-Object { $_.GetValue('DistributionName') }) }
$distro = if ($names -contains '${DISTRO}') { 'registered' } else { 'none' }
$paths = @('Machine', 'User') | ForEach-Object { [Environment]::GetEnvironmentVariable('Path', $_) }
$env:Path = (@($env:Path) + @($paths)) -join ';'
$docker = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
foreach ($root in 'HKLM:', 'HKCU:') {
  $key = $root + '\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Docker Desktop'
  if (-not $docker -and (Test-Path -LiteralPath $key)) { $docker = $key }
}
if (-not $docker) { $docker = 'none' }
'KOVO_DISTRO=' + $distro
'KOVO_DOCKER=' + $docker`

/** The value a probe script printed for `name`; null when it printed none (it failed, or did not get that far). */
const answer = (result, name) =>
  (result.code === 0 && new RegExp(`^${name}=(.+?)\\s*$`, 'm').exec(result.stdout)?.[1]) || null

/** What a look for a Docker that Kovo did not install found. @param {object} ctx @param {string | null} docker @returns {SandboxLeft} */
function reusedLeft(ctx, docker) {
  const last = 'If you removed that Docker for good, `kovo setup --reset --json` sets Kovo up from the start.'
  if (ctx.env.DOCKER_HOST?.trim())
    return kept(`Kovo runs in the Docker that DOCKER_HOST names, and it does not answer. Start it, ${AGAIN}. ${last}`)
  if (docker === null) return kept(`Kovo runs in a Docker that was already on this computer, and it does not answer. Start it, ${AGAIN}. ${last}`)
  if (docker !== 'none')
    return kept(`Kovo runs in the Docker that was already on this computer (${docker}), and it does not answer. Start Docker, ${AGAIN}. ${last}`)
  return { kind: 'gone', what: 'The Docker that Kovo used is no longer on this computer' }
}

/** @param {object} ctx @param {boolean} reused @returns {Promise<SandboxLeft>} */
async function windowsLeft(ctx, reused) {
  const probe = await runWindowsPowerShell(ctx, FIND_SANDBOX_PS, { timeoutMs: PROBE_TIMEOUT_MS })
  // A new distro goes into this folder, whichever sandbox was lost: a disk in it is never written over.
  const disk = join(ctx.homedir, '.kovo', 'wsl', 'ext4.vhdx')
  const found = look(ctx.homedir, disk)
  const distro = answer(probe, 'KOVO_DISTRO')
  if (distro !== 'none') {
    const what = distro === null ? 'Kovo could not check whether its WSL distro is still there' : "Kovo's WSL distro is still there, but WSL does not answer"
    return kept(`${what}, so setup installed nothing. Run setup again; if it says the same, restart Windows first.`)
  }
  if (found === 'unknown') return unreadable(disk)
  if (found === 'present') {
    if (!reused) return DISK_LEFT
    // Kovo ran somewhere else last, so this disk holds older data: using it is the user's choice.
    return kept(`Windows no longer lists Kovo's WSL distro, but its disk is still at ${disk}, so setup installed nothing over it. ` +
      `To use it again, run \`wsl --import-in-place ${DISTRO} "${disk}"\` (needs WSL). If you do not need its data, delete that file. ` +
      'After either one, run setup again.')
  }
  return reused ? reusedLeft(ctx, answer(probe, 'KOVO_DOCKER')) : GONE
}

/** @param {object} ctx @returns {Promise<SandboxLeft>} the Docker on Linux or macOS that Kovo did not install */
async function posixReusedLeft(ctx) {
  const probe = await runtimeCommandContext(ctx).exec('sh', ['-c', FIND_DOCKER_SH, 'sh', ctx.homedir], { timeoutMs: PROBE_TIMEOUT_MS })
  return reusedLeft(ctx, answer(probe, 'KOVO_DOCKER'))
}

/** Kovo's Colima VM: `colima start` attaches whatever is left of the profile, so only its programs are ever new. */
function colimaLeft(ctx) {
  const p = macPaths({ .../** @type {any} */ (ctx), homedir: () => ctx.homedir })
  const disks = join(ctx.homedir, '.colima', '_lima', '_disks', 'colima-kovo')
  const found = [p.colimaProfileDir, p.colimaLogDir, disks].map(path => look(ctx.homedir, path))
  if (found.includes('unknown')) return unreadable(p.colimaProfileDir)
  return found.includes('present') ? PROGRAMS_GONE : GONE
}

/**
 * What is left of the sandbox that last ran Kovo.
 * @param {object} ctx @param {string} home @param {SetupState} state @returns {Promise<SandboxLeft>}
 */
async function sandboxLeft(ctx, home, state) {
  // Kovo may have moved since the sandbox step, e.g. to a Docker Desktop installed later: ask about the engine it ran on last.
  const engine = startedEngine(home) ?? (state.steps.runtime.status === 'done' ? state.steps.runtime.details.engine : null)
  switch (ctx.platform) {
    case 'linux': {
      if (linuxEngine(state) === 'vm') return vmLeft(ctx)
      const own = rootlessLeft(ctx)
      if (engine === 'kovo-rootless-docker') return own
      // The reused Docker answers: only its compose is missing, which the install adds.
      const info = await runtimeCommandContext(ctx).exec('docker', ['info'], { timeoutMs: PROBE_TIMEOUT_MS })
      if (info.code === 0) return PROGRAMS_GONE
      return own.kind === 'gone' ? posixReusedLeft(ctx) : own
    }
    case 'darwin':
      return engine === KOVO_ENGINE_SOURCE ? colimaLeft(ctx) : posixReusedLeft(ctx)
    case 'win32':
      return windowsLeft(ctx, engine !== 'wsl-kovo')
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/** One sentence: the sandbox is gone, and what was lost with it when Kovo had already run there. */
function goneNote(what, state) {
  if (!isPassed(state.steps.start)) return `${what}, so setup installs a new one.`
  const lost = state.steps.model_key.status === 'done' ? 'earlier runs, saved test accounts and OpenRouter key' : 'earlier runs and saved test accounts'
  return `${what}, and Kovo's ${lost} were in it, so setup installs a new, empty sandbox.`
}

/**
 * Run the sandbox step's install for a sandbox whose data is still there. No step opens again: the answers and the lab are true.
 * @param {object} ctx @param {string} home @param {SetupState} state @param {() => Promise<Install>} install
 * @returns {Promise<Recovery>}
 */
async function installAgain(ctx, home, state, install) {
  dropRuntimeReady(home, ctx.now())
  const job = await install()
  if (job.kind === 'running') return { kind: 'installing', poll: job.poll }
  const { result } = job
  if (result.kind === 'ready') return { kind: 'repaired' }
  if (result.kind !== 'restart_required' || 'reason' in result) return { kind: 'issue', result }
  // Windows opens setup at every sign-in from now on, until the `ready` step has run again.
  saveSetupState(home, { ...state, steps: { ...state.steps, ready: { status: 'pending' } } })
  const reason = 'Windows needs a restart before Kovo can start from that disk. Save your work in other apps first. ' +
    'Kovo setup opens again when you sign in.'
  return { kind: 'issue', result: { ...result, reason, action: 'Restart Windows, then run setup again.' } }
}

/**
 * Deal with a missing sandbox: open the steps again when it is proven gone, install again around data that is still there,
 * else say what is there. Every sentence for the user is given to `say` before an install starts.
 * @param {object} ctx setup context (KOVO_HOME set) @param {string} home @param {SetupState} state
 * @param {{ checkHealth: Function }} deps
 * @param {() => Promise<Install>} install the sandbox step's own install @param {(note: string) => void} say
 * @returns {Promise<Recovery>}
 */
export async function recoverSandbox(ctx, home, state, deps, install, say) {
  let left = await sandboxLeft(ctx, home, state)
  // Files can be deleted under a server that still runs.
  if (left.kind === 'gone' && isPassed(state.steps.start) && (await deps.checkHealth(ctx, localConnection(ctx, home))).ok)
    left = RUNS_WITHOUT_FILES
  left = await restartOnce(ctx, home, left)
  appendSetupLog(home, `sandbox=${left.kind}`)
  switch (left.kind) {
    case 'gone': {
      const note = goneNote(left.what, state)
      say(note)
      const next = reopenLostSandbox(state, ctx.platform)
      saveSetupState(home, next)
      // They belong to the lost server.
      rmSync(sessionPath(home), { force: true })
      recordStartedStack(home, null)
      dropRuntimeReady(home, ctx.now())
      return { kind: 'reopened', state: next }
    }
    case 'programs_gone': {
      const note = "Programs of Kovo's sandbox are missing, but its data is still there: setup installs only the programs again."
      say(note)
      return installAgain(ctx, home, state, install)
    }
    case 'disk_left': {
      say('Kovo found its earlier data and is starting from it: Windows no longer listed its sandbox, but the disk is still there.')
      return installAgain(ctx, home, state, install)
    }
    case 'kept': {
      const remediation = [{ title: 'Run setup again after doing what the message says', command: STEP_COMMAND_RESUME }]
      return { kind: 'issue', result: { kind: 'blocked', reason: left.reason, remediation } }
    }
    default:
      throw new CliError(`Unexpected sandbox check: ${String(/** @type {any} */ (left).kind)}`)
  }
}
