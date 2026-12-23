// The installer took an older commit because the newer ones had no server images yet (`behind` in install.json): every
// `kovo setup` and `kovo status` envelope says so, since an agent never reads the installer's stderr.
import { installSource } from './version.mjs'

/**
 * The installer line that updates a git-ref install, for this OS. `ref` passed the install.json ref check (no quoting).
 * @param {{ platform: string }} ctx @param {string} ref
 */
function reinstallCommand(ctx, ref) {
  const base = `https://raw.githubusercontent.com/kovo-sh/kovo/${ref}/install`
  return ctx.platform === 'win32'
    ? `$env:KOVO_INSTALL_NO_SETUP='1'; $env:KOVO_INSTALL_REF='${ref}'; irm ${base}/install.ps1 | iex`
    : `curl -fsSL ${base}/install.sh | KOVO_INSTALL_REF=${ref} sh -s -- --no-setup`
}

/**
 * Add the `install_behind` warning and `data.install` to every envelope of an install that skipped newer commits.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {{ platform: string, installSource?: () => import('./version.mjs').InstallSource }} ctx
 */
export function withInstallBehind(emit, ctx) {
  const source = (ctx.installSource ?? installSource)()
  if (source.kind === 'package' || source.behind === null) return emit
  const { ref, commit, behind } = source
  const install = { ref, commit, ...behind }
  const message = `Kovo is installed from commit ${String(commit).slice(0, 12)}, not the newest of ${ref}: `
    + `${behind.skipped} newer commit(s) had no server images yet at install time. Images publish about 5 minutes after a `
    + `push. To update then, run this in a shell, then kovo setup --json (setup progress is kept): ${reinstallCommand(ctx, ref)}`
  return (status, said, data = {}, fixes = [], warnings = []) =>
    emit(status, said, { ...data, install }, fixes, [...warnings, { code: 'install_behind', message }])
}
