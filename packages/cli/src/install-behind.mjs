// The command that updates this install (`updateCommand`), and the words every message uses to say so (`updateKovo`).
//
// Also: the installer took an older commit because the newer ones had no server images yet (`behind` in install.json). The first
// `kovo setup` or `kovo status` envelope after the install says so, since an agent never reads the installer's stderr.
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { npmProgram } from './npm-program.mjs'
import { commandOnPath } from './util.mjs'
import { CLI_VERSION, compareVersions, INSTALL_DIR, installedRelease, installSource, isNpxRun, isPlaced } from './version.mjs'

const SHOWN_MARKER = '.install-behind-shown'

/**
 * @typedef {{ platform: string, env: Record<string, string | undefined>, installDir?: string,
 *   installSource?: () => import('./version.mjs').InstallSource }} InstallCtx `installDir`, `installSource`: test seams
 * @typedef {{ kind: 'command', command: string } | { kind: 'pinned', what: string }} UpdateCommand `pinned`: the install
 *   names one commit or release (`what`), so running its installer again installs the same Kovo
 */

/**
 * @typedef {{ kind: 'installer' | 'npx_setup' | 'npm_global' | 'npx_run', command: string } | { kind: 'pinned', what: string }} UpdateWay
 *   how this Kovo was installed, and the command that updates it. `installer` and `npx_setup` replace the CLI in ~/.kovo/cli, and
 *   `npx_setup` runs its setup too; `npm_global` replaces the CLI only; `npx_run` moves the server, and updates a CLI in
 *   ~/.kovo/cli first when there is one
 */

/**
 * The installer line that updates an install the installer made, for this OS and with the downloader it has (curl, else
 * wget). `ref` passed the install.json ref check (no quoting); null: the newest npm release.
 * @param {{ platform: string, env: Record<string, string | undefined> }} ctx @param {string | null} ref
 */
export function reinstallCommand(ctx, ref) {
  const base = `https://raw.githubusercontent.com/kovo-sh/kovo/${ref ?? 'main'}/install`
  if (ctx.platform === 'win32') {
    const from = ref === null ? '' : ` $env:KOVO_INSTALL_REF='${ref}';`
    return `$env:KOVO_INSTALL_NO_SETUP='1';${from} irm ${base}/install.ps1 | iex`
  }
  const fetch = !commandOnPath('curl', ctx.env) && commandOnPath('wget', ctx.env) ? 'wget -qO-' : 'curl -fsSL'
  return `${fetch} ${base}/install.sh | ${ref === null ? '' : `KOVO_INSTALL_REF=${ref} `}sh -s -- --no-setup`
}

/** The one commit or release a git-ref install names, or null when its ref moves. @param {import('./version.mjs').InstallSource} source */
function pinnedTo(source) {
  if (source.kind === 'package') return null
  const ref = source.ref.toLowerCase()
  const names = /^[0-9a-f]{40}$/.test(ref) || (/^[0-9a-f]{7,}$/.test(ref) && source.commit?.startsWith(ref))
  if (names) return `commit ${ref.slice(0, 12)}`
  // A release whose images were late got an older commit: installing it again does bring the newer one.
  const release = installedRelease(source)
  return release === null ? null : `release ${release}`
}

/**
 * The command that updates this install, CLI included. `kovo upgrade` is never it: on a release it only moves the server to
 * the release of the CLI that runs it, and on a git install it changes nothing and prints this command.
 * The next `kovo setup` or `kovo lab boot` of the new CLI moves the server along. Asks no network whether there is a newer Kovo.
 * @param {InstallCtx} ctx @param {'unknown' | 'release'} [newer] `release`: a release newer than this Kovo is out, so a
 *   prerelease moves on to it @returns {UpdateCommand}
 */
export function updateCommand(ctx, newer = 'unknown') {
  const way = updateWay(ctx, newer)
  return way.kind === 'pinned' ? way : { kind: 'command', command: way.command }
}

/**
 * The npm tag that gets a newer Kovo. `latest` is older than a prerelease until its release is out: `next` is the newest prerelease.
 * @param {'unknown' | 'release'} [newer] as for {@link updateCommand}
 */
export const npmChannel = (newer = 'unknown') => (newer === 'unknown' && CLI_VERSION.includes('-') ? 'next' : 'latest')

/**
 * {@link updateCommand}, with how this Kovo was installed.
 * @param {InstallCtx} ctx @param {'unknown' | 'release'} [newer] @returns {UpdateWay}
 */
export function updateWay(ctx, newer = 'unknown') {
  const source = (ctx.installSource ?? installSource)()
  const what = pinnedTo(source)
  if (what !== null) return { kind: 'pinned', what }
  if (source.kind === 'installed') return { kind: 'installer', command: reinstallCommand(ctx, source.ref) }
  const channel = npmChannel(newer)
  const stay = channel === 'next'
  // The installer, or `npx @kovo-sh/cli setup`, puts a release in ~/.kovo/cli. npm would leave that CLI as it is, and it moves
  // the server back.
  const dir = ctx.installDir ?? INSTALL_DIR
  if (isPlaced(dir)) {
    // Both leave the same files, so a release does not tell which it was: the installer line updates either.
    return stay
      ? { kind: 'npx_setup', command: `${npmProgram(ctx, 'npx')} @kovo-sh/cli@${channel} setup` }
      : { kind: 'installer', command: reinstallCommand(ctx, null) }
  }
  const global = dir.split(/[\\/]/).includes('node_modules') && !isNpxRun(dir)
  // For a CLI that npx runs, `upgrade` moves the server to the newest release. It installs no CLI, but updates one in ~/.kovo/cli first
  // (`installedDoes` in self-install.mjs), so that no older Kovo stays behind.
  return global
    ? { kind: 'npm_global', command: `${npmProgram(ctx, 'npm')} install -g @kovo-sh/cli@${channel}` }
    : { kind: 'npx_run', command: `${npmProgram(ctx, 'npx')} @kovo-sh/cli@${channel} upgrade` }
}

/**
 * Is this the tag of a release from before v0.0.7-rc.1? Those have no installer script, and do not write down which server they started.
 * @param {string} tag
 */
export const isBeforeInstaller = tag => /^v\d+\.\d+\.\d+/.test(tag) && compareVersions(tag, '0.0.7') < 0

/**
 * The line that gets the Kovo of an earlier server pin, the way this one was installed where that Kovo can be, and that Kovo's name.
 * `installs`: in place of this one, and `kovo up` starts the server then; `runs`: npx runs it at once, and the line starts the server
 * too; `runs_beside`: the same, and this Kovo stays installed; `unnamed`: it can have been a commit or a release, so no line fits both.
 * @param {InstallCtx} ctx @param {import('./version.mjs').ServerPin | undefined} pin undefined: nobody knows it, so the line has
 *   `<version>` in its place @returns {{ kind: 'installs' | 'runs' | 'runs_beside', name: string, command: string } | { kind: 'unnamed', name: string }}
 */
export function earlierKovo(ctx, pin) {
  if (pin !== undefined && pin.kind !== 'release') {
    const commit = pin.kind === 'exact' ? pin.commit : (pin.cliCommit ?? pin.imageCommit)
    return { kind: 'installs', name: `the Kovo of commit ${commit.slice(0, 12)}`, command: reinstallCommand(ctx, commit) }
  }
  const name = pin === undefined ? 'that version' : `Kovo ${pin.tag}`
  if (pin === undefined && (ctx.installSource ?? installSource)().kind === 'installed') return { kind: 'unnamed', name }
  const way = updateWay(ctx).kind
  const version = `@kovo-sh/cli@${pin === undefined ? '<version>' : pin.tag.replace(/^v/, '')}`
  if (way === 'npm_global') return { kind: 'installs', name, command: `${npmProgram(ctx, 'npm')} install -g ${version}` }
  const isNpx = way === 'npx_run'
  if (!isNpx && pin !== undefined && !isBeforeInstaller(pin.tag)) {
    return { kind: 'installs', name, command: reinstallCommand(ctx, pin.tag) }
  }
  return { kind: isNpx ? 'runs' : 'runs_beside', name, command: `${npmProgram(ctx, 'npx')} ${version} up` }
}

/** How an install that names one commit or release gets another Kovo. @param {string} what */
export const pinnedNote = what =>
  `this Kovo is pinned to ${what}, so no command updates it: to get another version, run the Kovo installer again with ` +
  'KOVO_INSTALL_REF set to a branch, or unset for the newest release'

/** The computer and install this process runs on, for code that is handed no CLI context. */
export const THIS_INSTALL = Object.freeze({ platform: process.platform, env: process.env })

/**
 * The words that tell the user to update Kovo, to end a sentence with. `then`: what to do once it is updated.
 * @param {InstallCtx} ctx @param {string} then e.g. "then retry"
 */
export function updateKovo(ctx, then) {
  const update = updateCommand(ctx)
  return update.kind === 'pinned' ? `${pinnedNote(update.what)}, ${then}` : `update Kovo with \`${update.command}\`, ${then}`
}

/**
 * True for the one call that gets to show the warning. The marker sits beside install.json, in the directory the
 * installers replace on every run, so a reinstall shows the warning once more. The exclusive create is the claim: two
 * calls at the same moment cannot both show it.
 * @param {{ err: (line: string) => void }} ctx @param {string} dir
 */
function claimFirstShowing(ctx, dir) {
  try {
    writeFileSync(join(dir, SHOWN_MARKER), '', { flag: 'wx' })
    return true
  } catch (error) {
    if (error?.code === 'EEXIST') return false
    // An unwritable install must not stop setup: the warning is shown, and may repeat.
    ctx.err(`[kovo] Could not record that the install_behind warning was shown (${error?.code ?? error}); it may repeat.`)
    return true
  }
}

/**
 * For an install that skipped newer commits: `data.install` (with `updateCommand`) on every envelope, and the
 * `install_behind` warning on the first one after the install. Wrap the emit that really prints, so an envelope that is
 * swallowed on the way (the Windows resume window polling a job) does not use up the one showing.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {{ platform: string, env: Record<string, string | undefined>, err: (line: string) => void, installDir?: string }} ctx `installDir` is a test seam
 */
export function withInstallBehind(emit, ctx) {
  const dir = ctx.installDir ?? INSTALL_DIR
  const source = installSource(dir)
  if (source.kind === 'package' || source.behind === null) return emit
  const { ref, commit, behind } = source
  const install = { ref, commit, ...behind, updateCommand: reinstallCommand(ctx, ref) }
  const message = `Safe to continue: this install is ${behind.skipped} commit(s) behind ${ref}, because newer server images `
    + 'were not published yet. To update later, re-run the installer (data.install.updateCommand); setup progress is kept.'
  return (status, said, data = {}, fixes = [], warnings = []) => {
    const first = claimFirstShowing(ctx, dir) ? [{ code: 'install_behind', message }] : []
    return emit(status, said, { ...data, install }, fixes, [...warnings, ...first])
  }
}
