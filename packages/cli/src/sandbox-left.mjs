// What is left on this computer of the sandbox Kovo ran in, when its engine does not answer. Setup reads it before it installs
// anything again (`setup-sandbox-gone.mjs`); every other command reads it to say why the engine does not answer. It only looks.
import { accessSync, constants, readFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { join } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { look, provenGone } from './runtime/docker-gone.mjs'
import { lastDocker, runtimeCommandContext, runWindowsPowerShell } from './runtime/index.mjs'
import { isOurPid } from './runtime/linux-engine.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { livePid, vmPaths } from './runtime/linux-vm.mjs'
import { macPaths } from './runtime/macos.mjs'
import { DISTRO } from './runtime/windows.mjs'
import { linuxEngine, loadSetupState, recordedSandbox } from './setup-state.mjs'
import { lastEngine } from './stack-started.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./runtime/last-docker.mjs').LastDocker} LastDocker
 * @typedef {{ kind: 'program' } | { kind: 'folder', folder: string } | { kind: 'none' }} Trace what Kovo saw of a Docker that does not
 *   answer: a docker program; no program, but the folder of its socket; or nothing, which proves nothing
 * @typedef {{ kind: 'gone', what: string } | { kind: 'programs_gone' } | { kind: 'disk_left' }
 *   | { kind: 'reused_down', cause: string, fix: string, trace: Trace } | { kind: 'kept', reason: string }} SandboxLeft
 *   `gone`: proven, `what` says so in words that start a sentence. `programs_gone`: the sandbox and its data are there, and
 *   the install only puts Kovo's programs back. `disk_left`: Windows no longer lists the distro Kovo ran in, but its disk is
 *   there, and the install registers that disk again (`runtime/windows.mjs` never imports over one).
 *   `reused_down`: a Docker that Kovo did not install does not answer; `cause` is a sentence without its period, `fix` whole ones.
 *   `kept`: something is there or could not be checked; `reason` says what to do
 */

const PROBE_TIMEOUT_MS = 20_000
export const AGAIN = 'then run setup again'
const GONE = Object.freeze({ kind: 'gone', what: "Kovo's sandbox is no longer on this computer" })
const PROGRAMS_GONE = Object.freeze({ kind: 'programs_gone' })
const DISK_LEFT = Object.freeze({ kind: 'disk_left' })
export const kept = reason => ({ kind: /** @type {const} */ ('kept'), reason })

const unreadable = path => kept(`Kovo could not check whether its sandbox is still in ${path}, so setup installed nothing. ` +
  `If that folder is on a drive that is not connected, connect it, ${AGAIN}.`)

/** Does the background engine that Kovo's pidfile names still run? @param {string} homedir @param {string} pidfile */
async function engineStillRuns(homedir, pidfile) {
  try {
    const pid = readFileSync(pidfile, 'utf8').trim()
    return /^\d+$/.test(pid) && (await isOurPid({ fs: fsp, homedir }, pid))
  } catch (error) {
    if (error?.code === 'ENOENT') return false
    throw error
  }
}

export const RUNS_WITHOUT_FILES = kept("Files of Kovo's sandbox are gone, but it still runs, so setup installed nothing over it. " +
  `Restart this computer, ${AGAIN}.`)

/** @param {{ homedir: string }} ctx @returns {Promise<SandboxLeft>} */
async function vmLeft({ homedir }) {
  const p = vmPaths(homedir)
  const disk = look(homedir, p.disk)
  if (disk === 'unknown') return unreadable(p.vm)
  if (disk === 'absent') return (await livePid({ fs: fsp }, p)) !== null ? RUNS_WITHOUT_FILES : GONE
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

/** @param {{ homedir: string }} ctx @returns {Promise<SandboxLeft>} Kovo's own rootless Docker */
async function rootlessLeft({ homedir }) {
  const p = linuxPaths(homedir)
  const [manifest, data] = [look(homedir, p.manifest), look(homedir, p.dataRoot)]
  if (manifest === 'unknown' || data === 'unknown') return unreadable(p.root)
  // Installed, and "missing" all the same: its engine answers, and only a client program (compose, buildx) is not there.
  if (manifest === 'present') return readable(p.manifest) ? PROGRAMS_GONE : unreadable(p.root)
  // The install puts the programs back and starts the engine on the data that is there (`runtime/linux.mjs`).
  if (data === 'present') return PROGRAMS_GONE
  return (await engineStillRuns(homedir, p.pidfile)) ? RUNS_WITHOUT_FILES : GONE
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

/**
 * What a look for a Docker that Kovo did not install found.
 * @param {object} ctx @param {string | null} docker @param {LastDocker} last @returns {SandboxLeft}
 */
function reusedLeft(ctx, docker, last) {
  const removed = 'If you removed that Docker for good, `kovo setup --reset --json` sets Kovo up from the start.'
  /** @param {string} which @param {string} start @param {Trace} [trace] @returns {SandboxLeft} */
  const down = (which, start, trace = { kind: 'none' }) =>
    ({ kind: 'reused_down', cause: `Kovo runs in ${which}, and it does not answer`, fix: `${start}, ${AGAIN}. ${removed}`, trace })
  const host = last.kind === 'users' ? last.host : null
  // The record knows better than DOCKER_HOST, which may name another Docker by now. A socket is of a Docker on this computer.
  if (host !== null && !host.startsWith('unix://')) return down(`the Docker at ${redactText(host)}`, 'Start it')
  if (host === null && ctx.env.DOCKER_HOST?.trim()) return down('the Docker that DOCKER_HOST names', 'Start it')
  if (docker === null) return down('a Docker that was already on this computer', 'Start it')
  if (docker !== 'none') return down(`the Docker that was already on this computer (${docker})`, 'Start Docker', { kind: 'program' })
  const proof = provenGone(ctx, last)
  if (proof.kind === 'gone') return { kind: 'gone', what: 'The Docker that Kovo used is no longer on this computer' }
  const which = host === null ? 'a Docker that was already on this computer' : `the Docker at ${redactText(host)}`
  return down(which, 'Start it', proof.folder === null ? { kind: 'none' } : { kind: 'folder', folder: proof.folder })
}

/**
 * The user's Docker that Kovo ran in is gone, and Kovo's own sandbox from before that is there. It may hold older data, so using it
 * is the user's choice.
 * @param {string} gone a clause that starts a sentence @param {string} sandbox what is left, as one
 */
const olderSandbox = (gone, sandbox) =>
  kept(`${gone}. ${sandbox}. To set Kovo up from the start on that older data, run \`kovo setup --reset --json\`.`)

/** @param {object} ctx @param {LastDocker} last @returns {Promise<SandboxLeft>} */
async function windowsLeft(ctx, last) {
  const probe = await runWindowsPowerShell(ctx, FIND_SANDBOX_PS, { timeoutMs: PROBE_TIMEOUT_MS })
  // A new distro goes into this folder, whichever sandbox was lost: a disk in it is never written over.
  const disk = join(ctx.homedir, '.kovo', 'wsl', 'ext4.vhdx')
  const found = look(ctx.homedir, disk)
  const distro = answer(probe, 'KOVO_DISTRO')
  const users = last.kind === 'own' ? GONE : reusedLeft(ctx, answer(probe, 'KOVO_DOCKER'), last)
  if (last.kind === 'users' && users.kind !== 'gone') return users
  if (last.kind === 'users' && distro !== 'none')
    return olderSandbox(users.what, "Kovo's own WSL distro, which it used before that, is still on this computer")
  if (distro !== 'none') {
    const what = distro === null ? 'Kovo could not check whether its WSL distro is still there' : "Kovo's WSL distro is still there, but WSL does not answer"
    return kept(`${what}, so setup installed nothing. Run setup again; if it says the same, restart Windows first.`)
  }
  if (found === 'unknown') return unreadable(disk)
  if (found === 'present') {
    if (last.kind === 'own') return DISK_LEFT
    // Kovo ran somewhere else last, so this disk holds older data: using it is the user's choice.
    return kept(`Windows no longer lists Kovo's WSL distro, but its disk is still at ${disk}, so setup installed nothing over it. ` +
      `To use it again, run \`wsl --import-in-place ${DISTRO} "${disk}"\` (needs WSL), then \`kovo setup --reset --json\`. ` +
      'If you do not need its data, delete that file, then run setup again.')
  }
  return users
}

/** @param {object} ctx @param {LastDocker} last @returns {Promise<SandboxLeft>} the Docker on Linux or macOS that Kovo did not install */
async function posixReusedLeft(ctx, last) {
  const probe = await runtimeCommandContext(ctx).exec('sh', ['-c', FIND_DOCKER_SH, 'sh', ctx.homedir], { timeoutMs: PROBE_TIMEOUT_MS })
  return reusedLeft(ctx, answer(probe, 'KOVO_DOCKER'), last)
}

/**
 * Kovo ran in a Docker it did not install, and that does not answer. Without a record that says so for sure (`lastDocker`), Kovo's own
 * Docker counts while its programs are there.
 * @param {object} ctx @param {SandboxLeft} own what is left of Kovo's own Docker @param {LastDocker} last @returns {Promise<SandboxLeft>}
 */
async function reusedOrOwn(ctx, own, last) {
  const { manifest, dataRoot } = linuxPaths(ctx.homedir)
  const installed = own.kind !== 'gone' && (own.kind !== 'programs_gone' || look(ctx.homedir, manifest) === 'present')
  if (installed && last.kind !== 'users') return own
  const left = await posixReusedLeft(ctx, last)
  if (own.kind === 'gone' || left.kind !== 'gone') return left
  return olderSandbox(left.what, `The data of Kovo's own Docker, which it used before that, is still in ${dataRoot}`)
}

/** Does the Docker of the user's answer their docker command? @param {object} ctx @param {string[]} at the options that name it */
const answers = async (ctx, at) =>
  (await runtimeCommandContext(ctx).exec('docker', [...at, 'info'], { timeoutMs: PROBE_TIMEOUT_MS })).code === 0

/** {@link reusedOrOwn} on a Mac. @param {object} ctx @param {LastDocker} last @returns {Promise<SandboxLeft>} */
async function macReusedLeft(ctx, last) {
  const own = colimaLeft(ctx)
  // The record does not say whose Docker it was, and Kovo's own VM is there.
  if (last.kind === 'none' && own.kind !== 'gone') return own
  // It answers: only a program is missing, which the install adds.
  if (last.kind === 'users' && (await answers(ctx, last.host === null ? [] : ['--host', last.host]))) return PROGRAMS_GONE
  const left = await posixReusedLeft(ctx, last)
  if (left.kind !== 'gone' || own.kind === 'gone') return left
  if (own.kind === 'kept') return own
  return olderSandbox(left.what, "Kovo's own virtual machine, which it used before that, is still on this computer")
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
export async function sandboxLeft(ctx, home, state) {
  const last = lastDocker(ctx, home, () => state)
  switch (ctx.platform) {
    case 'linux': {
      if (linuxEngine(state) === 'vm') return vmLeft(ctx)
      const own = await rootlessLeft(ctx)
      if (last.kind === 'own') return own
      // The reused Docker answers: only its compose is missing, which the install adds.
      if (await answers(ctx, [])) return PROGRAMS_GONE
      return reusedOrOwn(ctx, own, last)
    }
    case 'darwin':
      return last.kind === 'own' ? colimaLeft(ctx) : macReusedLeft(ctx, last)
    case 'win32':
      return windowsLeft(ctx, last)
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/**
 * What is left of the user's Docker that Kovo last ran in, once it does not answer; null when Kovo is not known to have run in one.
 * `gone`: what Kovo had there went with it, so an uninstall has nothing to stop. A damaged setup file says nothing, and does not stop an
 * uninstall by itself: the record of the last start still counts.
 * @param {object} ctx @param {string} home @returns {Promise<SandboxLeft | null>}
 */
export async function usersDockerLeft(ctx, home) {
  const last = lastDocker(ctx, home)
  if (last.kind !== 'users') return null
  if (ctx.platform === 'linux') {
    const sandbox = recordedSandbox(home, ctx.now())
    if (sandbox.kind === 'recorded' && sandbox.engine === 'vm') return null
  }
  if (ctx.platform !== 'win32') return posixReusedLeft(ctx, last)
  const probe = await runWindowsPowerShell(ctx, FIND_SANDBOX_PS, { timeoutMs: PROBE_TIMEOUT_MS })
  return reusedLeft(ctx, answer(probe, 'KOVO_DOCKER'), last)
}

/** @param {object} ctx @param {string} home */
export const usersDockerGone = async (ctx, home) => (await usersDockerLeft(ctx, home))?.kind === 'gone'

/**
 * The answer of every command when the Docker that the user already had, and that setup put Kovo in, does not answer; null
 * when Kovo runs in its own sandbox, or something else is wrong.
 * @param {object} ctx @param {string} home @returns {Promise<Extract<SandboxLeft, { kind: 'reused_down' }> | null>}
 */
export async function reusedDockerDown(ctx, home) {
  const state = recordedSandbox(home, ctx.now()).kind === 'unreadable' ? null : loadSetupState(home, ctx.now())
  if (state !== null && lastEngine(home, state) === null) return null
  const left = state === null ? await usersDockerLeft(ctx, home) : await sandboxLeft(ctx, home, state)
  return left?.kind === 'reused_down' ? left : null
}
