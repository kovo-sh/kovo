// Can Chromium start its sandbox where Kovo runs it? Browser persona sign-in launches Chromium with its sandbox on
// (never `--no-sandbox`) inside the kovo container, on whatever kernel the engine runs: the host's on native Linux, a
// VM's on macOS, Windows and the Linux Kovo VM. So the check is a probe: launch Chromium in the running kovo container,
// with that container's own security options (seccomp, AppArmor, no capabilities), exactly as sign-in does. A plain
// `unshare -Ur` would not do: the scoped AppArmor fix grants userns to the Playwright headless shell only.
//   pass     Chromium started sandboxed
//   fail     the probe ran and Chromium could not start (its own error lines are the detail)
//   unknown  the probe could not run (no kovo container yet, engine down): never reported as a pass
// On native Linux the host sysctl `kernel.apparmor_restrict_unprivileged_userns` stays as the cause explanation, and
// it alone is enough to fail (the preflight before `kovo up`, when no container runs yet).
import { APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_PATH, chromiumProfileLines } from './runtime/chromium-userns.mjs'
import { VM_ENGINE } from './runtime/linux-vm-runtime.mjs'
import { KOVO_ENGINE_SOURCE } from './runtime/macos.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'

const APPARMOR_USERNS_SYSCTL = APPARMOR_RESTRICT_SYSCTL
const APPARMOR_USERNS_PROFILE = CHROMIUM_PROFILE_PATH
const APPARMOR_USERNS_HINT = 'Run `kovo setup --json`: it writes ~/.kovo/run/enable-sandbox.sh with the scoped '
  + `${APPARMOR_USERNS_PROFILE} AppArmor profile (the restriction stays on for everything else); run that script once as root.`
/** A Chromium launch on a slow, cold engine takes seconds; this bounds a hung `docker compose exec`. */
export const SANDBOX_PROBE_TIMEOUT_MS = 120_000

const MARKER = 'kovo-sandbox-probe:'
const PLAYWRIGHT = 'playwright-core'
/**
 * Runs in the kovo image as the container's own user; `import()` under `node -e` resolves from the working directory
 * (the image's WORKDIR /app, where the server's playwright-core lives).
 */
const PROBE_SCRIPT = [
  `import(${JSON.stringify(PLAYWRIGHT)})`,
  '  .then(m => (m.chromium ?? m.default.chromium).launch({ chromiumSandbox: true, timeout: 60000 }))',
  '  .then(browser => browser.close())',
  `  .then(() => console.log('${MARKER} ok'), error => {`,
  `    console.log('${MARKER} launch_failed')`,
  '    console.error(String(error && error.message ? error.message : error))',
  '    process.exitCode = 1',
  '  })',
].join('\n')

/** `docker compose` args (after the project flags) that run the probe in the running kovo container. */
export const SANDBOX_PROBE_ARGS = Object.freeze(['exec', '-T', 'kovo', 'node', '-e', PROBE_SCRIPT])

/**
 * @typedef {{ kind: 'pass' } | { kind: 'fail', detail: string } | { kind: 'unknown', reason: string }} SandboxProbe
 * @typedef {{ kind: 'native_linux' } | { kind: 'kovo_vm' } | { kind: 'other', name: string }} SandboxEngine
 *   `kovo_vm`: a VM Kovo owns and repairs itself (the macOS Colima profile, the Linux Kovo VM); `other`: an engine the
 *   user runs (Docker Desktop, OrbStack, their own Colima, Kovo's WSL distro), which Kovo never changes
 * @typedef {{ ok: boolean, detail: string, hint: string }} HostUserns
 * @typedef {{ kind: 'pass' | 'fail' | 'unknown', detail: string, hint: string }} SandboxCheck
 */

const lines = text => String(text ?? '').split(/\r?\n/).map(line => line.trim()).filter(Boolean)

/**
 * Read the probe's output: its marker line decides pass / fail; without one the probe never ran. Only stdout marker
 * lines and stderr (the launch error, or Docker's own error) are read; nothing else from the container is echoed.
 * @param {{ code: number, stdout?: string, stderr?: string }} res @returns {SandboxProbe}
 */
export function readSandboxProbe(res) {
  const out = lines(res.stdout)
  const err = lines(res.stderr).join(' | ') || `exit ${res.code}`
  if (res.code === 0 && out.includes(`${MARKER} ok`)) return { kind: 'pass' }
  if (out.includes(`${MARKER} launch_failed`)) return { kind: 'fail', detail: err }
  return { kind: 'unknown', reason: err }
}

/** @param {string} platform @param {string} engine `Ready.engine` of the runtime Kovo drives @returns {SandboxEngine} */
export function sandboxEngine(platform, engine) {
  if (engine === VM_ENGINE || (platform === 'darwin' && engine === KOVO_ENGINE_SOURCE)) return { kind: 'kovo_vm' }
  if (platform === 'linux') return { kind: 'native_linux' }
  return { kind: 'other', name: engine }
}

/**
 * Ubuntu 23.10+/24.04 host AppArmor userns gate, read from the host's own sysctl. Applies only when Chromium runs on
 * this host's kernel (native Linux engine); `ctx.readTextFile` is injectable.
 * @param {{ platform: string, readTextFile: (path: string) => string }} ctx @param {string} home Kovo home
 * @returns {HostUserns}
 */
export function checkHostUserns(ctx, home) {
  if (ctx.platform !== 'linux' || selectedLinuxEngine(home) === 'vm') {
    return { ok: true, detail: 'Chromium does not run on this host\'s kernel', hint: APPARMOR_USERNS_HINT }
  }
  let raw
  try {
    raw = ctx.readTextFile(APPARMOR_USERNS_SYSCTL)
  } catch (error) {
    if (error?.code === 'ENOENT') return { ok: true, detail: 'kernel has no AppArmor userns restriction', hint: APPARMOR_USERNS_HINT }
    return { ok: false, detail: `cannot read ${APPARMOR_USERNS_SYSCTL}: ${error?.message ?? error}`, hint: APPARMOR_USERNS_HINT }
  }
  const value = String(raw).trim()
  const detail = `kernel.apparmor_restrict_unprivileged_userns=${value}`
  if (value === '0') return { ok: true, detail, hint: APPARMOR_USERNS_HINT }
  if (value === '1') {
    try {
      ctx.readTextFile(APPARMOR_USERNS_PROFILE)
      return { ok: true, detail: `${detail} with scoped ${APPARMOR_USERNS_PROFILE} profile`, hint: APPARMOR_USERNS_HINT }
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        return { ok: false, detail: `cannot read ${APPARMOR_USERNS_PROFILE}: ${error?.message ?? error}`, hint: APPARMOR_USERNS_HINT }
      }
    }
  }
  return { ok: false, detail: `${detail} blocks the Chromium sandbox (browser persona sign-in fails)`, hint: APPARMOR_USERNS_HINT }
}

/** How to fix a failed probe on `engine`. @param {SandboxEngine} engine @param {HostUserns | null} host */
function fixHint(engine, host) {
  switch (engine.kind) {
    case 'native_linux':
      return host !== null && !host.ok
        ? APPARMOR_USERNS_HINT
        : 'Allow unprivileged user namespaces for Chromium on this host (docs/DOCKER.md, "Chromium sandbox"), never '
          + 'with --no-sandbox; then run `kovo doctor` again.'
    case 'kovo_vm':
      return 'Run `kovo setup --json`: it installs the scoped kovo-chromium-userns AppArmor profile inside the Kovo VM '
        + '(the restriction stays on for everything else). Then run `kovo doctor` again.'
    case 'other':
      return `Kovo never changes a Docker engine it does not own (${engine.name}). If its VM kernel restricts user `
        + 'namespaces (`sysctl kernel.apparmor_restrict_unprivileged_userns` prints 1), run this as root inside that VM, '
        + `then restart Kovo (\`kovo up\`):\n${chromiumProfileLines().join('\n')}`
    default:
      throw new Error(`unknown sandbox engine ${JSON.stringify(engine)}`)
  }
}

/**
 * The Chromium sandbox verdict from the probe, the engine Kovo drives and (native Linux) the host sysctl.
 * @param {SandboxProbe} probe @param {SandboxEngine} engine @param {HostUserns | null} host null off native Linux
 * @returns {SandboxCheck}
 */
export function judgeChromiumSandbox(probe, engine, host) {
  const cause = host === null ? '' : `; host ${host.detail}`
  switch (probe.kind) {
    case 'pass':
      return { kind: 'pass', detail: `Chromium starts sandboxed in the kovo container${cause}`, hint: fixHint(engine, host) }
    case 'fail':
      return {
        kind: 'fail',
        detail: `Chromium cannot start its sandbox in the kovo container, so browser persona sign-in fails: ${probe.detail}${cause}`,
        hint: fixHint(engine, host),
      }
    case 'unknown':
      if (host !== null && !host.ok) return { kind: 'fail', detail: host.detail, hint: fixHint(engine, host) }
      return {
        kind: 'unknown',
        detail: `unknown: the Chromium sandbox probe could not run in the kovo container (${probe.reason})${cause}`,
        hint: 'Start Kovo (`kovo up`), then run `kovo doctor` again: the check launches Chromium in the kovo container.',
      }
    default:
      throw new Error(`unknown sandbox probe ${JSON.stringify(probe)}`)
  }
}
