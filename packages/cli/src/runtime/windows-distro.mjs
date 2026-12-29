// The life of Kovo's WSL distro: finding the disk of an earlier one and registering it again, provisioning, starting, and copying
// a Windows-side repo into it. `windows.mjs` downloads and imports a new one.
import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import { copiedAmount } from '../copied-amount.mjs'
import { folderPlace, placeRefusal } from '../folder-place.mjs'
import { MERGE_NEXT, mergeContainer, mergeProgram } from '../lab-copy.mjs'
import { knownAmount } from '../terminal-progress.mjs'
import { hideDistro } from './windows-desktop.mjs'
import { dockerdFailedMarker, ensureDistroDockerd, wslRuntime } from './windows-engine.mjs'
import { feedDistro, forgetGiven } from './windows-files.mjs'
import { shareNothing } from './windows-folders.mjs'
import {
  ASSETS, blocked, DISTRO, distroDir, distroDisk, kovoDir, RESUME_COMMAND, run, tellPart, wslFailure, wslText,
} from './windows-host.mjs'

/**
 * @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./windows-host.mjs').Remediation} Remediation
 * @typedef {import('./windows-host.mjs').Blocked} Blocked
 * @typedef {import('./windows-host.mjs').InstallResult} InstallResult
 */

/**
 * Windows lists its distros in the registry. When Kovo's is not listed but its disk is still there, that disk holds Kovo's
 * data: register it again as it is. WSL leaves the file alone when that fails, and so does Kovo.
 * @param {RuntimeCtx} ctx @returns {Promise<InstallResult>}
 */
export async function adoptDistro(ctx) {
  const disk = distroDisk(ctx)
  ctx.log(`windows: ${disk} is there but not registered: registering it again`)
  const added = await run(ctx, 'wsl', ['--import-in-place', DISTRO, disk])
  if (added.code !== 0) {
    return blocked(`The disk of Kovo's WSL distro is still at ${disk}, but WSL could not use it: ` +
      `${wslFailure(added).replace(/\.$/, '')}. Setup left it ` +
      'as it is and made no new one. Run setup again; if it says the same, restart Windows first. To start with a new, empty ' +
      'sandbox instead, move that file to another folder, then run setup again.')
  }
  // A failure from before the distro was lost says nothing about this start.
  await ctx.fs.rm(dockerdFailedMarker(ctx), { recursive: true, force: true })
  const started = await startAdopted(ctx)
  if (started.kind !== 'blocked') return started
  return { ...started, reason: `Kovo's earlier data is still in ${disk}, but its sandbox did not start from it. ${started.reason}` }
}

/** @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
async function startAdopted(ctx) {
  // share-nothing.sh writes this line last, as provision.sh of an older Kovo did. Running the script again on a distro with data changes none of the data.
  const provisioned = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'grep', '-q', '^appendWindowsPath', '/etc/wsl.conf'])
  if (provisioned.code !== 0) return provisionDistro(ctx, { title: 'Retry Kovo setup', command: RESUME_COMMAND })
  return startDistro(ctx)
}

/**
 * The disk of an earlier distro. `unreachable`: a link on the way to it leads nowhere, such as a folder moved to a drive that
 * is not connected. Only "no such file" without such a link means that there is none.
 * @param {RuntimeCtx} ctx @returns {Promise<'none' | 'there' | 'unreachable'>}
 */
export async function earlierDisk(ctx) {
  const noFile = path => ctx.fs.access(path).then(() => false, error => error?.code === 'ENOENT')
  if (!(await noFile(distroDisk(ctx)))) return 'there'
  for (const path of [kovoDir(ctx), distroDir(ctx), distroDisk(ctx)]) {
    const link = await ctx.fs.lstat(path).then(stat => stat.isSymbolicLink(), error => {
      if (error?.code === 'ENOENT') return false
      throw error
    })
    if (link && (await noFile(path))) return 'unreachable'
  }
  return 'none'
}

/** What `provision.sh` lets apk print: how much of the packages is installed, in apk's own count of bytes and packages. */
const APK_PROGRESS = /^(\d+)\/(\d+)( \w+)?$/

/** @param {RuntimeCtx} ctx @param {Remediation} fix what to do when it fails @returns {Promise<InstallResult>} */
export async function provisionDistro(ctx, fix) {
  forgetGiven()
  const script = await ctx.fs.readFile(join(ASSETS, 'provision.sh'), 'utf8')
  const label = 'installing Docker in the sandbox'
  tellPart(ctx, 2, label)
  const onLine = line => {
    const done = APK_PROGRESS.exec(line.trim())
    if (done !== null) tellPart(ctx, 2, label, knownAmount(Number(done[1]), Number(done[2]), 'units'))
  }
  const prov = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-s'], { input: script, onLine })
  if (prov.code !== 0 || !prov.stdout.includes('KOVO_PROVISIONED')) {
    return blocked(`Provisioning the kovo distro failed (code ${prov.code}): ${wslText(prov.stderr).trim().slice(-400)}`, [fix])
  }
  const closed = await shareNothing(ctx)
  if (closed.kind === 'failed') return blocked(`The settings of the kovo distro could not be written: ${closed.reason}`, [fix])
  // The settings take effect with a restart: Docker starts for the first time in a distro without the drives of Windows.
  await run(ctx, 'wsl', ['--terminate', DISTRO])
  return startDistro(ctx)
}

/** @param {RuntimeCtx} ctx @returns {Promise<InstallResult>} */
async function startDistro(ctx) {
  tellPart(ctx, 2, 'starting Docker in the sandbox')
  const engine = await ensureDistroDockerd(ctx)
  if (engine.kind !== 'up') return engine
  // WSL has just registered it, whatever an earlier one was.
  await hideDistro(ctx)
  ctx.log('windows: kovo distro ready')
  return wslRuntime()
}

/**
 * Make the given files (NUL-separated on stdin, via xargs) executable. A tracked file may be absent from the copy
 * (deleted, or under node_modules), so only regular files are touched. With `-f` and an empty IFS an unquoted `$f`
 * stays one word, and the script needs no double quotes to survive the Windows command line.
 */
const CHMOD_EXEC = 'set -f; IFS=; for f do if [ -f $f ] && [ ! -L $f ]; then chmod 0755 $f || exit 1; fi; done'

/**
 * Set the executable bit on every file git records as 100755 in the checkout at `winPath`. A folder that is not a
 * readable git checkout (or a Windows without git) has no recorded modes to restore.
 * @param {RuntimeCtx} ctx @param {string} winPath @param {string} distroPath
 * @returns {Promise<{ kind: 'restored', files: number } | Blocked>}
 */
async function restoreExecBits(ctx, winPath, distroPath) {
  const listed = await run(ctx, 'git', ['-C', winPath, '-c', 'core.fsmonitor=false', 'ls-files', '-s', '-z'])
  if (listed.code !== 0) {
    ctx.log(`windows: no git file modes for the repo copy (code ${listed.code}): ${listed.stderr.trim()}`)
    return { kind: 'restored', files: 0 }
  }
  const files = listed.stdout.split('\0').filter(entry => entry.startsWith('100755 '))
    .map(entry => `${distroPath}/${entry.slice(entry.indexOf('\t') + 1)}`)
  if (files.length === 0) return { kind: 'restored', files: 0 }
  const input = files.map(file => `${file}\0`).join('')
  const set = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'xargs', '-0', 'sh', '-c', CHMOD_EXEC, 'sh'], { input })
  if (set.code !== 0) return blocked(`Restoring the repo's executable files in the distro failed (code ${set.code}): ${wslFailure(set).slice(-400)}`)
  ctx.log(`windows: restored the executable bit on ${files.length} file(s)`)
  return { kind: 'restored', files: files.length }
}

/** Installed packages: the lab installs its own, for Linux. */
const NOT_COPIED = 'node_modules'

/**
 * Copy a Windows-side repo into the distro. Windows' bundled tar.exe packs the tree, and its output goes straight to busybox tar in the
 * distro: the archive is written nowhere. Windows files carry no executable bit, so the ones git records are set again. The files are
 * unpacked beside the copy the engine reads and then merged into it (`lab-copy.mjs`): containers may be running on that copy, and what
 * the lab wrote there stays. A pack that breaks off never gets there.
 * @param {RuntimeCtx} ctx @param {string} winPath
 * @param {{ image: string, mode: import('../lab-copy.mjs').CopyMode,
 *   onAmount?: (amount: import('./windows-host.mjs').Amount | null) => void }} merge `image`: the Kovo server image, already in the
 *   distro; `onAmount` hears how much of what is in the files is on its way there, once it is known how much that is
 * @returns {Promise<{ kind: 'imported', distroPath: string } | Blocked>}
 */
export async function importRepo(ctx, winPath, merge) {
  // Setup refuses these when the app is chosen; an app an older version recorded, or one named with --repo, ends here.
  const refusal = placeRefusal(folderPlace({ platform: 'win32', cwd: 'C:\\' }, winPath))
  if (refusal !== null) return blocked(`${refusal.reason} ${refusal.hint}`, [])
  if (!/^[A-Za-z]:\\[^"%^&|<>\r\n]*$/.test(winPath)) {
    return blocked(`Unsupported repo path for import (need an absolute drive path without " % ^ & | < >): ${winPath}`)
  }
  const { onAmount = () => {}, ...how } = merge
  const trimmed = winPath.replace(/\\+$/, '')
  const slug = basename(trimmed.replaceAll('\\', '/')).replace(/[^A-Za-z0-9._-]/g, '_') || 'app'
  const id = createHash('sha256').update(trimmed.toLowerCase()).digest('hex').slice(0, 8)
  const apps = '/var/lib/kovo/apps'
  const distroPath = `${apps}/${slug}-${id}`
  const next = `${apps}/.${slug}-${id}.next`
  const inDistro = (argv, opts) => run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', ...argv], opts)
  const engine = await ensureDistroDockerd(ctx)
  if (engine.kind !== 'up') return engine
  // Each step runs its program directly (`--exec`): the path is an argv entry, never part of a shell script.
  for (const step of [['rm', '-rf', next], ['mkdir', '-p', next]]) {
    const prep = await inDistro(step)
    if (prep.code !== 0) return blocked(`Could not prepare ${distroPath} in the distro (${step[0]}): ${wslFailure(prep)}`)
  }
  // No cmd.exe pipe: cmd re-quotes the path (tar then cannot chdir to `"C:\..."`). Node quotes each argv entry.
  const args = ['-cf', '-', `--exclude=${NOT_COPIED}`, '-C', trimmed, '.']
  const pack = { kind: /** @type {const} */ ('command'), command: 'tar.exe', args }
  const amount = copiedAmount(trimmed, NOT_COPIED, onAmount)
  try {
    const unpack = await feedDistro(ctx, pack, ['tar', '-xf', '-', '-C', next], amount.onPiece).finally(amount.end)
    if (unpack.code !== 0) {
      return blocked(`Copying the repo into the distro failed (code ${unpack.code}): ${wslFailure(unpack).slice(-400)}`)
    }
    const modes = await restoreExecBits(ctx, trimmed, next)
    if (modes.kind === 'blocked') return modes
    const place = { copy: distroPath, state: `${apps}/.${slug}-${id}.state`, mounts: ['-v', `${next}:${MERGE_NEXT}:ro`] }
    const merged = await inDistro(['docker', 'run', '--rm', ...mergeContainer({ ...place, ...how })], { input: mergeProgram() })
    if (merged.code !== 0) {
      return blocked(`Updating the copy of the app in the distro failed (code ${merged.code}): ${wslFailure(merged).slice(-400)}`)
    }
  } finally {
    const cleared = await inDistro(['rm', '-rf', next])
    if (cleared.code !== 0) ctx.log(`windows: ${next} is left over: ${wslFailure(cleared)}`)
  }
  ctx.log(`windows: imported repo into ${distroPath}`)
  return { kind: 'imported', distroPath }
}
