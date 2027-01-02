// The kernel side of the Linux root script: userns sysctls, kernel modules (the firewall's and the network device's), and the
// rootlesskit and scoped Chromium AppArmor profiles, with the file each one leaves on the computer.
import {
  APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_NAME, CHROMIUM_PROFILE_PATH, chromiumProfileLines, profileLines,
} from './chromium-userns.mjs'
import {
  APPARMOR_PROFILE_NAME, exists, hasCommand, listDir, readOrNull, RESUME_COMMAND, run, systemPath,
} from './linux-host.mjs'
import { startedSinceChange } from './linux-restart.mjs'
import { onlyUserCan } from './linux-root-results.mjs'

/**
 * @typedef {import('./linux-root-results.mjs').RootStep} RootStep
 * @typedef {import('./linux-root-results.mjs').HostBlocked} HostBlocked
 * @typedef {{ kind: 'step', step: RootStep } | { kind: 'no_step' } | HostBlocked
 *   | Extract<import('./linux.mjs').InstallResult, { kind: 'restart_required' }>} ModuleFix `no_step`: the module is there, or
 *   Kovo's script already loads it at every start; `blocked`: the restart it needs already happened and did not help
 */

export const SYSCTL_FIXES = Object.freeze([
  ['/proc/sys/kernel/unprivileged_userns_clone', 'kernel.unprivileged_userns_clone', '1',
    'lets every program on this computer create user namespaces (a system setting)'],
  ['/proc/sys/user/max_user_namespaces', 'user.max_user_namespaces', '28633',
    'raises the user namespace limit of this computer from 0 to 28633'],
])
/** Kernel modules behind nft / iptables-nft and behind legacy iptables. */
const FIREWALL_MODULES = Object.freeze(['nf_tables', 'ip_tables'])
export const TUN_MODULE = 'tun'
/** Every module the root script can load. */
export const ROOT_MODULES = Object.freeze([...FIREWALL_MODULES, TUN_MODULE])

export const sysctlFile = key => `/etc/sysctl.d/99-kovo-${key.replaceAll('.', '-')}.conf`
export const profileFile = name => `/etc/apparmor.d/${name}`
/** Where the installed kernels have their modules, one folder each. */
const MODULES_DIR = '/lib/modules'
export const moduleFile = name => `/etc/modules-load.d/kovo-${name}.conf`

/** Six-line AppArmor profile granting userns to Kovo's rootlesskit only (Docker's documented Ubuntu 24.04 fix). */
export function apparmorProfile(rootlesskitPath) {
  return [
    'abi <abi/4.0>,',
    'include <tunables/global>',
    `profile ${APPARMOR_PROFILE_NAME} "${rootlesskitPath}" flags=(unconfined) {`,
    '  userns,',
    `  include if exists <local/${APPARMOR_PROFILE_NAME}>`,
    '}',
  ].join('\n')
}

/**
 * The firewall tool Kovo's dockerd will drive: iptables when installed, else nft. Docker's static dockerd runs one of
 * them as a program; it bundles neither.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<'iptables' | 'nft' | null>}
 */
export async function firewallTool(ctx) {
  if (await hasCommand(ctx, 'iptables')) return 'iptables'
  return (await hasCommand(ctx, 'nft')) ? 'nft' : null
}

/** @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} module */
export const firewallModuleFix = (ctx, module) =>
  moduleFix(ctx, module, `loads firewall module ${module} at every start, to keep lab networks isolated`)

/** @returns {Promise<string>} the kernel module the installed firewall tool needs */
export async function firewallModule(ctx) {
  const [nft, legacy] = FIREWALL_MODULES
  if ((await firewallTool(ctx)) !== 'iptables') return nft
  const version = await run(ctx, 'sh', ['-c', 'iptables --version'], { ...ctx.env, PATH: systemPath(ctx) })
  return version.stdout.includes('legacy') ? legacy : nft
}

/**
 * What the sandbox needs to get kernel module `name`. Every root step that loads a module is built here: once a system
 * update has removed the running kernel's module folder (Arch replaces it in place), no script can load a module any
 * more, and only a restart helps. When the computer started after the last change of {@link MODULES_DIR}, that restart happened, and
 * it started the old kernel again.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} name
 * @param {string} change the plain words the user reads (one short line) @returns {Promise<ModuleFix>}
 */
export async function moduleFix(ctx, name, change) {
  const release = (await run(ctx, 'uname', ['-r'])).stdout.trim()
  if (await kernelFilesGone(ctx, release)) {
    if (await startedSinceChange(ctx, MODULES_DIR)) {
      return onlyUserCan(
        `This computer was restarted, but it still starts the kernel ${release}, whose files are gone, so Kovo's sandbox cannot ` +
          'start. Another restart does not help: the boot loader does not start the installed kernel.',
        `Have an administrator of this computer make it start an installed kernel (each has a folder in ${MODULES_DIR}): usually /boot ` +
          'was not mounted during the update, so mount it, install the kernel package again and restart',
      )
    }
    return {
      kind: 'restart_required',
      reason: `The system was updated, and the files of the running kernel (${release}) are gone, so Kovo's sandbox cannot start. ` +
        `Restart the computer, then run \`${RESUME_COMMAND}\`.`,
      action: 'Restart the computer, then continue setup',
      resumeCommand: RESUME_COMMAND,
    }
  }
  const file = moduleFile(name)
  if ((await moduleAvailable(ctx, name, release)) || (await exists(ctx, file))) return { kind: 'no_step' }
  const step = { change, undo: `delete ${file}, then restart`, lines: [`modprobe ${name}`, `echo ${name} > ${file}`] }
  return { kind: 'step', step }
}

/**
 * Another kernel's modules are installed (its folder has depmod's list) but not the running one's. With no other kernel to
 * start, as in a container whose `/lib/modules` is missing or empty, a restart would change nothing.
 */
async function kernelFilesGone(ctx, release) {
  if (release === '' || (await exists(ctx, `${MODULES_DIR}/${release}`))) return false
  for (const other of await listDir(ctx, MODULES_DIR)) {
    if (await exists(ctx, `${MODULES_DIR}/${other}/modules.dep`)) return true
  }
  return false
}

/** Is the kernel module loaded, or built into the running kernel? */
async function moduleAvailable(ctx, name, release) {
  if ((await readOrNull(ctx, '/proc/modules'))?.split('\n').some(line => line.split(' ')[0] === name)) return true
  return Boolean((await readOrNull(ctx, `${MODULES_DIR}/${release}/modules.builtin`))?.includes(`/${name}.ko`))
}

export async function apparmorRestricted(ctx) {
  return (await readOrNull(ctx, APPARMOR_RESTRICT_SYSCTL))?.trim() === '1'
}

/**
 * The Chromium sandbox inside the kovo container needs userns, which `kernel.apparmor_restrict_unprivileged_userns=1`
 * denies on every engine (system or rootless Docker). The fix is the scoped profile, never the global sysctl.
 * @returns {Promise<{ kind: 'fixes', reasons: string[], steps: RootStep[] }>}
 */
export async function chromiumFix(ctx) {
  if (!(await apparmorRestricted(ctx)) || (await exists(ctx, CHROMIUM_PROFILE_PATH))) {
    return { kind: 'fixes', reasons: [], steps: [] }
  }
  const step = profileStep(CHROMIUM_PROFILE_NAME, "only the Chromium in Kovo's container", chromiumProfileLines())
  return { kind: 'fixes', reasons: ['AppArmor blocks the Chromium sandbox (browser sign-in)'], steps: [step] }
}

/** Grant userns to Kovo's rootlesskit. @param {string} rootlesskitPath @returns {RootStep} */
export function rootlesskitStep(rootlesskitPath) {
  const lines = profileLines(APPARMOR_PROFILE_NAME, apparmorProfile(rootlesskitPath))
  return profileStep(APPARMOR_PROFILE_NAME, "only Kovo's Docker launcher", lines)
}

/** @param {string} name @param {string} who @param {string[]} lines @returns {RootStep} */
function profileStep(name, who, lines) {
  return { change: `lets ${who} create user namespaces (AppArmor)`, undo: `delete ${profileFile(name)}, then restart`, lines }
}
