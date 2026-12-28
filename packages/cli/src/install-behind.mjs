// The installer took an older commit because the newer ones had no server images yet (`behind` in install.json). The first
// `kovo setup` or `kovo status` envelope after the install says so, since an agent never reads the installer's stderr.
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { commandOnPath } from './util.mjs'
import { INSTALL_DIR, installSource } from './version.mjs'

const SHOWN_MARKER = '.install-behind-shown'

/**
 * The installer line that updates a git-ref install, for this OS and with the downloader it has (curl, else wget).
 * `ref` passed the install.json ref check (no quoting).
 * @param {{ platform: string, env: Record<string, string | undefined> }} ctx @param {string} ref
 */
export function reinstallCommand(ctx, ref) {
  const base = `https://raw.githubusercontent.com/kovo-sh/kovo/${ref}/install`
  if (ctx.platform === 'win32') {
    return `$env:KOVO_INSTALL_NO_SETUP='1'; $env:KOVO_INSTALL_REF='${ref}'; irm ${base}/install.ps1 | iex`
  }
  const fetch = !commandOnPath('curl', ctx.env) && commandOnPath('wget', ctx.env) ? 'wget -qO-' : 'curl -fsSL'
  return `${fetch} ${base}/install.sh | KOVO_INSTALL_REF=${ref} sh -s -- --no-setup`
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
