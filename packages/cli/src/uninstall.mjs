// `kovo uninstall [--purge]`: undo install/install.sh + install/install.ps1. The uninstall sequence accepts injected
// stack, runtime and file operations. uninstallLocal binds those operations to the installed CLI.
import { existsSync, lstatSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { stopAllJobs } from './background-job.mjs'
import { BYTES, isFile, replaceShellFile, withoutPathBlocks } from './install-layout.mjs'
import { canonicalPath, pathWithin } from './path-containment.mjs'
import { rememberedLabFolders } from './lab-folders.mjs'
import { mayNotRead, unreadableLabs } from './lab-own-files.mjs'
import { bootedLabs } from './lab-record.mjs'
import { elsewhereAfterUninstall } from './kovo-elsewhere.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { UNINSTALLED } from './lab-stop.mjs'
import { osProcessPort, stopSignInListener } from './openrouter-signin.mjs'
import { retireSandbox, runWindowsPowerShell, runtimeFor } from './runtime/index.mjs'
import { usersDockerLeft } from './sandbox-left.mjs'
import { linuxPaths } from './runtime/linux.mjs'
import { isKeptData } from './runtime/linux-engine-data.mjs'
import { vmPaths } from './runtime/linux-vm.mjs'
import { macPaths } from './runtime/macos.mjs'
import { isKovosMachine } from './runtime/macos-vm-files.mjs'
import { loadSetupState } from './setup-state.mjs'
import { OtherKovoError, UsersDockerDownError, downStack, resolveStackConfig, stackPaths } from './stack.mjs'
import { DOCKER_GONE, dockerPurge, isFailure, OWN_ENGINE_REMOVED, removedForGood } from './uninstall-docker.mjs'
import { steadyProgress } from './uninstall-progress.mjs'
import { MARK_BEGIN, MARK_END } from './user-command.mjs'
import { CliError, isQuestion } from './util.mjs'
import { removeFromUserPath } from './windows-user-path.mjs'

/** The shell rc files install.sh made itself (one absolute path per line), in `~/.kovo`. */
const CREATED_RC_FILES = 'created-rc-files'
/**
 * What `~/.kovo` still needs until the last step: Node, the CLI, the `kovo` command, the list for the PATH step, and what a
 * retry has to know about the sandbox.
 */
const REMOVED_LAST = Object.freeze(['runtime', 'cli', 'bin', CREATED_RC_FILES, OWN_ENGINE_REMOVED])

/** Every rc file install.sh may have written a PATH block into, relative to the user's home. */
const POSIX_RC_FILES = Object.freeze([
  '.zshrc', '.zprofile', '.bashrc', '.bash_profile', '.profile', join('.config', 'fish', 'conf.d', 'kovo.fish'),
])

/**
 * @typedef {{ command: string, why: string }} Fix
 * @typedef {{ kind: 'done', detail: string } | { kind: 'skipped', reason: string } | { kind: 'failed', detail: string }
 *   | { kind: 'left_behind', detail: string, fixes: Fix[] } | { kind: 'needs_root', detail: string, command: string,
 *     adminLine: import('./runtime/linux.mjs').AdminLine } | { kind: 'left_to_user', detail: string }} StepResult
 *   `left_behind`: a failed step that knows by name what is still there; each fix removes one of them.
 *   `needs_root`: the step did what it could without root; `command` (e.g. `sudo sh ~/.kovo-uninstall-root.sh`,
 *   from the runtime's one root-command helper)
 *   removes the root-owned rest, and `adminLine` says who runs it. Kovo never runs sudo itself.
 *   `left_to_user`: no failure; lines that do nothing without Kovo stay in a file that Kovo must not or cannot change, and `detail`
 *   names both.
 *
 * @typedef {{
 *   name: string,
 *   run: (opts: { purge: boolean }) => Promise<StepResult>,
 * }} CleanupHook
 *   Runtime cleanup supplied by the glue: with `purge` it removes Kovo's own sandbox, else it stops it and keeps its data.
 *   Hooks run after the stack is stopped.
 *
 * @typedef {{
 *   kovoHome: string,
 *   userHome: string,
 *   platform: NodeJS.Platform,
 *   stopBackground: () => Promise<StepResult>,
 *   stopLabs: () => Promise<StepResult>,
 *   stopStack: (opts: { purge: boolean }) => Promise<StepResult>,
 *   removeDockerData: () => Promise<StepResult>,
 *   removeImages: () => Promise<StepResult>,
 *   runtimeCleanup: readonly CleanupHook[],
 *   removeWindowsUserPath: (binDir: string) => Promise<StepResult>,
 *   removeData: () => Promise<StepResult>,
 *   removeTree: (path: string) => Promise<StepResult>,
 *   progress: import('./uninstall-progress.mjs').SteadyProgress,
 * }} UninstallCtx
 *   `kovoHome` is `~/.kovo` (resolve it with `resolveHome`), `userHome` is `os.homedir()` (rc files live there).
 *   `stopBackground` stops every Kovo background process through its `<kovoHome>/run` pid record (the OpenRouter
 *   sign-in listener, start / lab boot jobs) first, so none restarts a lab or outlives the uninstall.
 *   `stopLabs` comes right after the stack stops. For a `purge` it removes the labs `kovo lab boot` started, else it stops them
 *   and keeps them with their data. That is all of them, beside another Kovo only those of this one (`lab-scope.mjs`), and
 *   none when the stack step found that only another Kovo uses this Docker.
 *   `stopStack` removes the stack's containers and keeps its volumes; for a `purge` it only stops them, because a lab may
 *   still use the volumes. `removeDockerData` then removes what Kovo has left in the user's Docker, volumes included, and
 *   checks that it is gone; `removeImages` does the same for images (both purge only). `removeWindowsUserPath` drops `binDir`
 *   from the Windows *user* PATH (only called on win32). `removeData` deletes everything in `kovoHome` that the `kovo`
 *   command does not need to run (purge only). `removeTree` deletes a directory (`defaultRemoveTree`
 *   covers POSIX; on Windows the glue must defer deleting the runtime the running `node.exe` lives in). `progress` tells the
 *   user what goes on, at a steady pace from the start of each long step ({@link stepLabel}).
 *
 * @typedef {{ step: string, result: StepResult }} StepRecord
 *
 * @typedef {{ kind: 'uninstalled', purged: boolean, steps: StepRecord[] }
 *   | { kind: 'needs_root', purged: boolean, steps: StepRecord[], remediation: Fix[],
 *     adminLine: import('./runtime/linux.mjs').AdminLine }
 *   | { kind: 'partial', purged: boolean, steps: StepRecord[], failed: StepRecord[], remediation: Fix[] }
 *   | { kind: 'blocked', reason: string, steps: StepRecord[], remediation: Fix[] }} UninstallResult
 *   `blocked`: nothing was removed because the stack could not be stopped (removing the runtime first would strand
 *   running containers with no CLI left to stop them). `partial`: some steps failed. The `kovo` command is removed only when
 *   everything before it succeeded, so the command in `remediation` runs.
 */

/**
 * Remove Kovo: stop the stack and the labs (they stay, with their data), run runtime cleanup hooks, delete `~/.kovo/runtime`, `~/.kovo/cli`, `~/.kovo/bin`
 * and the PATH entries. With `purge`, the labs, the stack's volumes and Kovo's images are removed too, and the whole
 * `~/.kovo` (stack files, settings, data, setup state) is deleted. A failed step keeps the `kovo` command and all it runs on
 * (Node, the CLI, its PATH entry), so the user can run the uninstall again.
 *
 * @param {UninstallCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<UninstallResult>}
 */
export async function uninstall(ctx, { purge }) {
  /** @type {StepRecord[]} */
  const steps = []
  const record = async (step, fn) => {
    const label = stepLabel(step, purge)
    if (label !== null) ctx.progress.start(label)
    let result
    try {
      result = await runStep(fn)
    } finally {
      ctx.progress.stop()
    }
    steps.push({ step, result })
    return result
  }

  await record('stop_background', () => ctx.stopBackground())
  const stopped = await record('stop_stack', () => ctx.stopStack({ purge }))
  if (isFailure(stopped)) {
    return {
      kind: 'blocked',
      reason: `Kovo was not uninstalled: ${stopped.detail}`,
      steps,
      remediation: [
        { command: 'kovo doctor', why: 'diagnose why Docker / the stack cannot be reached' },
        { command: purge ? 'kovo uninstall --purge' : 'kovo uninstall', why: 'retry once the stack can be stopped' },
      ],
    }
  }

  // The engine is still up (runtime cleanup comes later); a stopped stack does not hold the lab networks.
  await record('stop_labs', () => ctx.stopLabs())
  if (purge) {
    await record('remove_docker_data', () => ctx.removeDockerData())
    await record('remove_images', () => ctx.removeImages())
  }
  for (const hook of ctx.runtimeCleanup) await record(`runtime_cleanup:${hook.name}`, () => hook.run({ purge }))

  const intact = () => steps.every(s => !isFailure(s.result))
  if (purge && intact()) await record('remove_data', () => ctx.removeData())
  if (intact()) {
    const binDir = join(ctx.kovoHome, 'bin')
    if (ctx.platform === 'win32') await record('remove_user_path', () => ctx.removeWindowsUserPath(binDir))
    else await record('remove_shell_path', async () => removePosixPathBlocks(ctx.userHome))
  }
  if (intact()) {
    if (purge) {
      await record('remove_kovo_home', () => ctx.removeTree(ctx.kovoHome))
    } else {
      for (const dir of ['cli', 'bin', 'runtime']) await record(`remove_${dir}`, () => ctx.removeTree(join(ctx.kovoHome, dir)))
    }
  }

  const failed = steps.filter(s => isFailure(s.result))
  // Once the `kovo` command is deleted, a retry it would run cannot be suggested (the failed steps say what is left).
  const retry = cliRemoved(steps, ctx.platform)
    ? []
    : [{ command: purge ? 'kovo uninstall --purge' : 'kovo uninstall', why: 'retry the failed steps' }]
  const rootSteps = steps.flatMap(s => (s.result.kind === 'needs_root' ? [s.result] : []))
  if (failed.length === 0 && rootSteps.length > 0) {
    return {
      kind: 'needs_root',
      purged: purge,
      steps,
      remediation: rootSteps.map(r => ({ command: r.command, why: r.detail })),
      // Only the Linux runtime leaves files of root, all in one script.
      adminLine: rootSteps[0].adminLine,
    }
  }
  if (failed.length === 0) return { kind: 'uninstalled', purged: purge, steps }
  return {
    kind: 'partial',
    purged: purge,
    steps,
    failed,
    remediation: [...failed.flatMap(s => (s.result.kind === 'left_behind' ? s.result.fixes : [])), ...retry],
  }
}

/**
 * What a step that can take long does, in words for the user; null for one that only edits a few files.
 * @param {string} step @param {boolean} purge
 */
function stepLabel(step, purge) {
  if (step.startsWith('runtime_cleanup:')) return purge ? "removing Kovo's sandbox" : "stopping Kovo's sandbox"
  switch (step) {
    case 'stop_stack':
      return 'stopping Kovo'
    case 'stop_labs':
      return purge ? 'removing the labs' : 'stopping the labs'
    case 'remove_docker_data':
      return "removing Kovo's containers and data from Docker"
    case 'remove_images':
      return "removing Kovo's images from Docker"
    case 'remove_data':
    case 'remove_kovo_home':
      return "deleting Kovo's files"
    default:
      return null
  }
}

/** Steps that delete the `kovo` command (`~/.kovo/bin/kovo` and the CLI it runs). */
const CLI_REMOVAL_STEPS = new Set(['remove_kovo_home', 'remove_bin', 'remove_cli'])

/**
 * True when a step deleted (or found already gone) the `kovo` command, or may have before it failed. On Windows a failed step
 * deleted nothing: it could not schedule the removal.
 * @param {StepRecord[]} steps @param {NodeJS.Platform} platform
 */
export function cliRemoved(steps, platform) {
  return steps.some(s => CLI_REMOVAL_STEPS.has(s.step) && (s.result.kind !== 'failed' || platform !== 'win32'))
}

/** Throws only a question for the user. @param {() => Promise<StepResult>} fn @returns {Promise<StepResult>} */
async function runStep(fn) {
  try {
    return await fn()
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'failed', detail: String(error?.message ?? error) }
  }
}

/**
 * Strip every `# >>> kovo >>>` … `# <<< kovo <<<` block (plus the blank line the installer put before it) from the rc files the
 * installers may have edited. Deletes `kovo.fish`, which they own outright, and any other file they made when nothing else is in
 * it; an empty file the user already had stays. A file whose marks are not in order, or that cannot be read or written, stays as
 * it is and stops nothing.
 *
 * @param {string} userHome
 * @returns {StepResult}
 */
export function removePosixPathBlocks(userHome) {
  const edited = []
  const deleted = []
  const left = []
  const record = join(userHome, '.kovo', CREATED_RC_FILES)
  const created = existsSync(record) ? readFileSync(record, 'utf8').split('\n') : []
  for (const rel of POSIX_RC_FILES) {
    const file = join(userHome, rel)
    if (!isFile(file)) continue
    try {
      const before = readFileSync(file, BYTES)
      const found = withoutPathBlocks(before)
      if (found.kind === 'out_of_order') {
        left.push(`~/${rel} (its Kovo marks are not in order)`)
        continue
      }
      const ours = created.includes(file) || (rel.endsWith('kovo.fish') && found.rest !== before)
      if (ours && found.rest.trim() === '') {
        rmSync(file, { force: true })
        deleted.push(rel)
      } else if (found.rest !== before) replaceShellFile(file, found.rest)
      if (found.rest !== before) edited.push(rel)
    } catch (error) {
      left.push(`~/${rel} (${error?.message ?? error})`)
    }
  }
  // A later install records its own files: what the user makes in between is theirs.
  rmSync(record, { force: true })
  const done = [
    ...(edited.length ? [`removed the PATH block from ~/${edited.join(', ~/')}`] : []),
    ...(deleted.length ? [`deleted ~/${deleted.join(', ~/')} (made by the installer, nothing else in it)`] : []),
  ]
  if (left.length) {
    const byHand = `Left as they are: ${left.join(', ')}. If Kovo's lines are in there, delete them by hand: the marks ` +
      `\`${MARK_BEGIN}\` and \`${MARK_END}\`, and the line with \`.kovo/bin\`. They do nothing without Kovo.`
    return { kind: 'left_to_user', detail: [...done.map(text => `${text}.`), byHand].join(' ') }
  }
  return done.length
    ? { kind: 'done', detail: done.join('; ') }
    : { kind: 'skipped', reason: 'no Kovo PATH block in any shell rc file' }
}

/**
 * Default `removeTree`: recursive delete, `skipped` when the path is already gone.
 *
 * @param {string} path
 * @returns {Promise<StepResult>}
 */
export async function defaultRemoveTree(path) {
  if (!existsSync(path)) return { kind: 'skipped', reason: `${path} does not exist` }
  // Never the synchronous one: nothing could tell the user that it is still at work.
  await fsp.rm(path, { recursive: true, force: true, maxRetries: 3 })
  return { kind: 'done', detail: `removed ${path}` }
}

/**
 * Delete everything in `home` except {@link REMOVED_LAST}. An app checkout can hold files a container wrote as root, which
 * the user cannot delete: that has to fail while the `kovo` command still works.
 * @param {string} home @param {NodeJS.Platform} platform @returns {Promise<StepResult>}
 */
async function removeData(home, platform) {
  if (!existsSync(home)) return { kind: 'skipped', reason: `${home} does not exist` }
  if (platform === 'win32') return { kind: 'skipped', reason: 'Windows deletes the whole folder when Kovo exits.' }
  if (lstatSync(home).isSymbolicLink()) return { kind: 'skipped', reason: `${home} is a link; only the link is removed` }
  const entries = readdirSync(home).filter(name => !REMOVED_LAST.includes(name))
  for (const name of entries) await fsp.rm(join(home, name), { recursive: true, force: true, maxRetries: 3 })
  return entries.length
    ? { kind: 'done', detail: `removed ${entries.join(', ')} from ${home}` }
    : { kind: 'skipped', reason: 'no data files' }
}

async function removeWindowsUserPath(ctx, binDir) {
  const change = await removeFromUserPath(ctx, binDir)
  switch (change.kind) {
    case 'changed':
      return { kind: 'done', detail: 'Removed Kovo from the user PATH.' }
    case 'unchanged':
      return { kind: 'skipped', reason: 'Kovo is not on the user PATH.' }
    case 'failed':
      ctx.err(`[kovo] ${change.reason}`)
      return { kind: 'failed', detail: 'Could not update the Windows user PATH.' }
    default:
      throw new CliError('Unexpected user PATH change.')
  }
}

/**
 * Delete a folder. On Windows, one that holds the running `node.exe`, or `kovo.cmd` (in `commandDir`), goes only once Kovo has
 * ended: cmd.exe reads the rest of a batch file after the command in it, and when the file is gone by then, the uninstall ends in
 * "The system cannot find the path specified." and exit code 1. The second after that is for cmd.exe to finish.
 */
async function removeTree(ctx, path, commandDir) {
  const inUse = pathWithin(path, commandDir, ctx.platform) || process.execPath.toLowerCase().startsWith(`${path.toLowerCase()}\\`)
  if (ctx.platform !== 'win32' || !inUse || !existsSync(path)) return defaultRemoveTree(path)
  const res = await runWindowsPowerShell(
    ctx,
    '$ErrorActionPreference = "Stop"; ' +
      "Start-Process (Join-Path $PSHOME 'powershell.exe') -WindowStyle Hidden -ArgumentList '-NoProfile -NonInteractive -Command " +
      '"Wait-Process -Id $env:KOVO_UNINSTALL_PID -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; ' +
      'Remove-Item -LiteralPath $env:KOVO_UNINSTALL_PATH -Recurse -Force"\'',
    {
      cwd: ctx.homedir,
      env: { KOVO_UNINSTALL_PATH: path, KOVO_UNINSTALL_PID: String(process.pid) },
    },
  )
  return res.code === 0
    ? { kind: 'done', detail: `Scheduled removal of ${path} when Kovo exits.` }
    : { kind: 'failed', detail: `Could not schedule removal of ${path}.` }
}

/** @typedef {{ name: string, data: string }} KeptSandbox a sandbox Kovo made, and where its data is */

/** @param {string} homedir @returns {KeptSandbox[]} */
function linuxSandboxes(homedir) {
  const [engine, vm] = [linuxPaths(homedir), vmPaths(homedir)]
  return [
    // Its data can outlive its programs, and a later install starts on it.
    ...([engine.manifest, engine.dataRoot].some(path => existsSync(path)) ? [{ name: "Kovo's own Docker", data: engine.dataRoot }] : []),
    ...(existsSync(vm.disk) ? [{ name: 'the Kovo VM', data: vm.disk }] : []),
  ]
}

/** Kovo's own sandboxes on this computer whose data is there. @param {object} ctx @returns {Promise<KeptSandbox[]>} */
async function ownSandboxes(ctx) {
  switch (ctx.platform) {
    case 'linux':
      return linuxSandboxes(ctx.homedir)
    case 'darwin': {
      const paths = macPaths({ homedir: () => ctx.homedir })
      const { colima, dataDisk, colimaLogDir } = paths
      // The user can have a VM of that name; one that Kovo's own Colima runs is Kovo's sandbox, whoever made it.
      if (!existsSync(colima) && !(await isKovosMachine({ fs: fsp }, paths))) return []
      // Docker's data is on a disk of its own; without one it is in the VM's folder.
      const data = [dataDisk, colimaLogDir].find(path => existsSync(path))
      return data === undefined ? [] : [{ name: 'the Kovo VM', data }]
    }
    case 'win32': {
      const data = join(ctx.homedir, '.kovo', 'wsl', 'ext4.vhdx')
      return existsSync(data) ? [{ name: 'the Kovo WSL distro', data }] : []
    }
    default:
      return []
  }
}

async function hasOwnedRuntime(ctx) {
  switch (ctx.platform) {
    case 'linux':
      return (await ownSandboxes(ctx)).length > 0
    case 'darwin':
      // The VM is outside `~/.kovo`, so it can outlive Kovo's own Colima.
      return existsSync(macPaths({ homedir: () => ctx.homedir }).colima) || (await ownSandboxes(ctx)).length > 0
    case 'win32':
      return existsSync(join(ctx.homedir, '.kovo', 'wsl'))
    default:
      return false
  }
}

/** Is there data of Kovo's Docker that was set aside, or left by a trial? It is in the folder that the sandbox's cleanup deletes. */
function hasKeptEngineData(ctx) {
  const { root } = linuxPaths(ctx.homedir)
  return ctx.platform === 'linux' && existsSync(root) && readdirSync(root).some(isKeptData)
}

/** Whether an uninstall without `--purge` keeps a sandbox of Kovo's, or data of one. @param {object} ctx */
export const keepsSandbox = async ctx => (await hasOwnedRuntime(ctx)) || hasKeptEngineData(ctx)

/**
 * Stop the OpenRouter sign-in listener and every background job via their `<kovoHome>/run` records.
 * @param {string} home @returns {StepResult} `tell` takes what the user has to know of the jobs that got no signal
 */
export function stopBackgroundProcesses(home, port = osProcessPort, tell = (/** @type {string[]} */ _unsure) => {}) {
  const signIn = stopSignInListener(home, port)
  const { stopped: jobs, unsure } = stopAllJobs(home, port, UNINSTALLED)
  tell(unsure)
  const stopped = [...(signIn ? ['the OpenRouter sign-in listener'] : []), ...jobs.map(name => `job ${name}`)]
  return stopped.length
    ? { kind: 'done', detail: `Stopped ${stopped.join(', ')}.` }
    : { kind: 'skipped', reason: `No Kovo background process was ${unsure.length > 0 ? 'stopped' : 'running'}.` }
}

/**
 * @typedef {{ kind: 'dedicated', real: string } | { kind: 'refused', reason: string }} PurgeTarget
 */

/**
 * Whether `--purge` may recursively delete `target`. Both paths are compared symlink-resolved (trailing slashes,
 * `..` and links to the home directory all collapse), and the target is refused when it is a filesystem root, is the
 * user's home or contains it, or cannot be resolved (fail closed).
 * @param {string} target @param {string} userHome @param {NodeJS.Platform} platform @returns {PurgeTarget}
 */
export function purgeTarget(target, userHome, platform) {
  const real = canonicalPath(target)
  if (real.kind === 'unresolvable') return { kind: 'refused', reason: `${target} cannot be resolved (${real.reason})` }
  if (dirname(real.path) === real.path) return { kind: 'refused', reason: `${target} is the filesystem root` }
  const home = canonicalPath(userHome)
  if (home.kind === 'unresolvable')
    return { kind: 'refused', reason: `the home directory ${userHome} cannot be resolved (${home.reason})` }
  if (pathWithin(real.path, home.path, platform))
    return { kind: 'refused', reason: `${target} resolves to ${real.path}, which is or contains the home directory ${home.path}` }
  return { kind: 'dedicated', real: real.path }
}

/**
 * The apps Kovo ran in a lab, as host paths: those it wrote lab files into since the last purge, the one setup chose, and,
 * from an older Kovo, those whose lab record names a path of this computer (a sandbox that copies the app records its own
 * path). A record that cannot be read is said on stderr and never stops an
 * uninstall.
 * @param {object} ctx @param {string} home @returns {string[]}
 */
function labApps(ctx, home) {
  const apps = new Set()
  try {
    for (const { repo } of rememberedLabFolders(home)) apps.add(repo)
    const { app } = loadSetupState(home, ctx.now())
    if (app !== null && app.kind !== 'url') apps.add(app.path)
    for (const { restore } of bootedLabs(home)) if (restore !== null) apps.add(restore.root)
    for (const { unread } of unreadableLabs(home)) ctx.err(`[kovo] Kovo may not name every app that it tested: ${mayNotRead(unread)}.`)
  } catch (error) {
    ctx.err(`[kovo] Could not look up the apps Kovo tested: ${redactText(error?.message ?? error)}`)
  }
  return [...apps]
}

/**
 * The `.kovo/` folders of `apps` that are still there and outside Kovo's own folder (setup's GitHub clones live inside it).
 * @param {string[]} apps @param {string} home @param {NodeJS.Platform} platform @returns {{ path: string, env: boolean }[]}
 *   `env`: it holds a `.env` with the lab's secrets
 */
function labFolders(apps, home, platform) {
  return apps
    .filter(app => !pathWithin(home, app, platform) && existsSync(join(app, '.kovo')))
    .map(app => ({ path: join(app, '.kovo'), env: existsSync(join(app, LAB_ENV_FILE)) }))
}

/**
 * Wire the uninstaller to the selected local runtime and stack lifecycle. `keptPackages`: system packages Kovo's root
 * script installed on Linux, which the user may remove. `kvmGroup`: the kvm group change Kovo asked for, which they may undo.
 * `wsl`: `kept` when the sandbox is gone but WSL, which Kovo turned on, stays and no other distro uses it.
 * `keptSandboxes`: what an uninstall without `purge` stopped and turned off, and kept with its data.
 * `labFolders`: the `.kovo/` folders in the user's apps, which stay. `docker`: what stays in the user's own Docker
 * (`DockerReport`). `unsureJobs`: what the user has to know of the background jobs that may still run.
 */
export async function uninstallLocal(ctx, home, purge) {
  if (purge) {
    const target = purgeTarget(home, ctx.homedir, ctx.platform)
    if (target.kind === 'refused') {
      throw new CliError(`KOVO_HOME must point to a dedicated Kovo directory before --purge: ${target.reason}.`, {
        exitCode: 8,
      })
    }
  }
  const config = resolveStackConfig(ctx, home)
  const runtimeDir = join(ctx.homedir, '.kovo', 'runtime')
  const ownedRuntime = await hasOwnedRuntime(ctx)
  const preserveRuntime = !purge && (await keepsSandbox(ctx))
  /** @type {import('./runtime/linux.mjs').KeptPackage[]} */
  let keptPackages = []
  /** @type {import('./runtime/linux.mjs').KvmGroupChange} */
  let kvmGroup = { kind: 'none' }
  /** @type {'kept' | 'none'} */
  let wsl = 'none'
  /** @type {KeptSandbox[]} */
  let keptSandboxes = []
  /** @type {string[]} */
  let unsureJobs = []
  /** @type {StepResult | null} why the stack step had nothing to stop: only another Kovo is in this Docker, or it is gone */
  let nothingThere = null
  const docker = dockerPurge(ctx, { home, config, ownedRuntime })
  const progress = steadyProgress(line => ctx.err(`[kovo] ${line}`))
  // A purge looks in the other Docker itself, and deletes what is Kovo's there.
  if (!purge) docker.report.notes.push(...(await elsewhereAfterUninstall(ctx, home, progress)))
  // Read before the records that name the apps go.
  const apps = labApps(ctx, home)
  const result = await uninstall(
    {
      kovoHome: home,
      userHome: ctx.homedir,
      platform: ctx.platform,
      progress,
      stopBackground: async () => stopBackgroundProcesses(home, osProcessPort, unsure => (unsureJobs = unsure)),
      stopLabs: async () => {
        if (purge) return docker.labs()
        if (nothingThere !== null) return nothingThere
        if (!existsSync(stackPaths(home).compose))
          return { kind: 'skipped', reason: 'No stack files found.' }
        return docker.keepLabs()
      },
      stopStack: async () => {
        if (purge) return docker.stop()
        if (!existsSync(stackPaths(home).compose))
          return { kind: 'skipped', reason: 'No stack files found.' }
        try {
          const quiet = { ...ctx, err: () => {} }
          await docker.beforeDown(quiet)
          // The labs stop in the next step.
          await downStack(quiet, { dir: home, json: true }, async () => {})
          return { kind: 'done', detail: 'Stopped the Kovo stack.' }
        } catch (error) {
          if (isQuestion(error)) throw error
          // This Kovo has nothing running there, so there is nothing to stop.
          if (error instanceof OtherKovoError) {
            docker.onlyOther(error.other)
            nothingThere = { kind: 'skipped', reason: `Another Kovo (${error.other}) uses this Docker.` }
            return nothingThere
          }
          const left = await usersDockerLeft(ctx, home)
          docker.notDown(left)
          if (left?.kind === 'gone') return (nothingThere = DOCKER_GONE)
          const start = error instanceof UsersDockerDownError ? ' Start that Docker, then run uninstall again.' : ''
          return { kind: 'failed', detail: `${redactText(error?.message ?? error)}${start}${removedForGood(left)}` }
        }
      },
      removeDockerData: docker.data,
      removeImages: docker.images,
      runtimeCleanup: [
        {
          name: ctx.platform,
          run: async () => {
            const onRuntimeNotice = event => event.kind === 'progress' && progress.start(event.label)
            if (preserveRuntime) {
              const stopped = await retireSandbox({ ...ctx, onRuntimeNotice })
              if (stopped.kind === 'failed') return { kind: 'failed', detail: redactText(stopped.reason) }
              if ('packages' in stopped) keptPackages = stopped.packages
              keptSandboxes = await ownSandboxes(ctx)
              const kept = keptSandboxes.map(({ name, data }) => `${name} (data: ${data})`).join(', ')
              return { kind: 'done', detail: `Stopped and turned off, and kept with its data: ${kept || "Kovo's sandbox"}.` }
            }
            if (docker.needsRuntime())
              return { kind: 'skipped', reason: 'Kept until the rest is gone: the next try needs it to reach your Docker.' }
            const result = await runtimeFor({ ...ctx, onRuntimeNotice }, false).cleanup({ purge })
            if (result.kind === 'blocked') return { kind: 'failed', detail: redactText(result.reason) }
            // The stack, its labs and its images went with Kovo's own engine: a retry must not look for an engine to stop them.
            if (ownedRuntime) {
              rmSync(stackPaths(home).compose, { force: true })
              if (existsSync(home)) writeFileSync(join(home, OWN_ENGINE_REMOVED), '')
            }
            const removed = result.removed.join(', ')
            if ('rootFollowUp' in result) keptPackages = result.rootFollowUp.packages
            if ('kvmGroup' in result) kvmGroup = result.kvmGroup
            if ('wsl' in result) wsl = result.wsl
            if ('foreignVm' in result && result.foreignVm !== null) docker.report.notes.push(result.foreignVm)
            if ('rootFollowUp' in result && result.rootFollowUp.kind === 'needs_root') {
              const { leftovers, command, how, note, adminLine } = result.rootFollowUp
              return {
                kind: 'needs_root',
                detail: 'These system files were added by the one-time root script of Kovo setup, and only an administrator can ' +
                  `remove them: ${leftovers.join(', ')}. Run the command ${how}.${note}${removed && ` Kovo already removed: ${removed}.`}`,
                command,
                adminLine,
              }
            }
            return { kind: 'done', detail: removed || 'No Kovo runtime files to remove.' }
          },
        },
      ],
      removeWindowsUserPath: path => removeWindowsUserPath(ctx, path),
      removeData: async () => removeData(home, ctx.platform),
      removeTree: path =>
        removeTree(ctx, preserveRuntime && path === runtimeDir ? join(path, 'node') : path, join(home, 'bin')),
    },
    { purge },
  )
  return {
    result, unsureJobs, preserveRuntime, keptSandboxes, keptPackages, kvmGroup, wsl, labFolders: labFolders(apps, home, ctx.platform),
    docker: docker.report,
  }
}
