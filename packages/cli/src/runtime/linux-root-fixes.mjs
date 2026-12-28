// One-time root fixes for the Linux rootless runtime: the single root script (uidmap, nftables, the user bus, subordinate ids,
// userns sysctls, the rootlesskit and scoped Chromium AppArmor profiles) Kovo hands to the human, its package ledger, and the root
// uninstall script for those leftovers. Kovo never runs sudo itself.
import {
  APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_NAME, CHROMIUM_PROFILE_PATH, chromiumProfileLines, profileLines,
} from './chromium-userns.mjs'
import {
  APPARMOR_PROFILE_NAME, distroIds, exists, hasCommand, identity, linuxPaths, listDir, readOrNull, RESUME_COMMAND, rootRunner,
  run, runtimeDir, shQuote, systemPath,
} from './linux-host.mjs'
import { recordKvmGroupAsk } from './linux-kvm.mjs'
import { kvmGroupRoute, userBus } from './linux-session.mjs'

/**
 * @typedef {import('./linux.mjs').RootFollowUp} RootFollowUp
 * @typedef {{ change: string, undo: string, lines: string[], ledger?: string }} RootStep one change of the root script:
 *   its shell `lines` with the plain words the user reads before running them, and how to undo it (each a short phrase);
 *   a step that installs a package also has its `<manager>:<package>` ledger entry
 * @typedef {{ kind: 'step', step: RootStep } | { kind: 'no_step' }
 *   | Extract<import('./linux.mjs').InstallResult, { kind: 'restart_required' }>} ModuleFix `no_step`: the module is there, or
 *   Kovo's script already loads it at every start
 * @typedef {'newuidmap' | 'nft' | 'userBus'} RootTool what the root script can install: a missing program, or the systemd
 *   user units of the D-Bus session bus
 * @typedef {{ name: string, distros: string[], packages: Record<RootTool, string>, install: (pkg: string) => string[],
 *   remove: (pkg: string) => string, installed: (pkg: string) => string }} PackageManager `name` is its command, `distros`
 *   the os-release ids whose own manager it is, `packages` the package providing each tool, `remove` the undo command (it
 *   asks before removing),
 *   `installed` the shell test that the package is there
 */

const rpmInstalled = pkg => `rpm -q ${pkg} >/dev/null 2>&1`

/**
 * Every package manager Kovo's root script can use; a new one is one entry here. The order only decides on a host whose
 * os-release names none of them: Arch and openSUSE offer apt or dnf as ordinary extra packages, so a pacman or zypper
 * found next to those is more likely the distro's own.
 *
 * `userBus`, checked in each distro's own package index: `dbus.socket` (systemd user unit) is in Debian's
 * dbus-user-session, Arch's dbus and Leap 15's dbus-1. Newer openSUSE's dbus-1 and the Fedora / RHEL dbus-broker (which has
 * the bus's user service) require the package that has it (dbus-1-common, dbus-common).
 * @type {readonly PackageManager[]}
 */
const PACKAGE_MANAGERS = Object.freeze([
  {
    name: 'pacman',
    distros: ['arch'],
    packages: { newuidmap: 'shadow', nft: 'nftables', userBus: 'dbus' },
    // Never `-Sy <pkg>`: Arch does not support partial upgrades, and a full `-Syu` is the user's decision.
    install: pkg => hinted(`pacman -S --noconfirm ${pkg}`,
      `Kovo: could not install package ${pkg}. If the package list is out of date, update the whole system ` +
        'as root (pacman -Syu). If that update installed a new kernel, restart the computer. Then re-run this script.'),
    remove: pkg => `pacman -R ${pkg}`,
    installed: pkg => `pacman -Q ${pkg} >/dev/null 2>&1`,
  },
  {
    name: 'zypper',
    distros: ['opensuse', 'suse', 'sles'],
    // Tumbleweed splits newuidmap out of `shadow`, but `shadow` requires a package that has it.
    packages: { newuidmap: 'shadow', nft: 'nftables', userBus: 'dbus-1' },
    // zypper also exits non-zero when it installed the package but skipped a broken repository: a new script then goes on.
    install: pkg => hinted(`zypper --non-interactive install ${pkg}`,
      `Kovo: zypper reported a problem installing package ${pkg}. Check the repositories (zypper refresh, as root), ` +
        `then run ${RESUME_COMMAND} again as your normal user.`),
    remove: pkg => `zypper remove ${pkg}`,
    installed: rpmInstalled,
  },
  {
    name: 'apt-get',
    distros: ['debian', 'ubuntu'],
    packages: { newuidmap: 'uidmap', nft: 'nftables', userBus: 'dbus-user-session' },
    install: pkg => hinted(`apt-get update\napt-get install -y ${pkg}`,
      `Kovo: could not install package ${pkg}. Check the apt sources (/etc/apt/sources.list*), then re-run this script.`),
    remove: pkg => `apt-get remove ${pkg}`,
    // `dpkg -s` alone also succeeds for a removed package whose configuration files are still there.
    installed: pkg => `dpkg -s ${pkg} 2>/dev/null | grep -q '^Status: install ok installed'`,
  },
  {
    name: 'dnf',
    distros: ['fedora', 'rhel', 'centos'],
    packages: { newuidmap: 'shadow-utils', nft: 'nftables', userBus: 'dbus-broker' },
    install: pkg => [`dnf install -y ${pkg}`],
    remove: pkg => `dnf remove ${pkg}`,
    installed: rpmInstalled,
  },
])

/**
 * `commands` with an EXIT trap armed around them that prints a plain hint (no quotes in it) when `set -e` aborts, and still
 * records a package that was installed all the same ({@link packageStep} defines `kovo_record`).
 */
function hinted(commands, hint) {
  return [`trap 'rc=$?; [ "$rc" -eq 0 ] || echo "${hint}" >&2; kovo_record' EXIT`, ...commands.split('\n'), 'trap - EXIT']
}

const SYSCTL_FIXES = Object.freeze([
  ['/proc/sys/kernel/unprivileged_userns_clone', 'kernel.unprivileged_userns_clone', '1',
    'lets every program on this computer create user namespaces (a system setting)'],
  ['/proc/sys/user/max_user_namespaces', 'user.max_user_namespaces', '28633',
    'raises the user namespace limit of this computer from 0 to 28633'],
])
/** What dockerd's fatal line says when its firewall setup failed (moby v29 libnetwork: firewall_linux, nft_exec, iptables). */
const DAEMON_FATAL = 'failed to start daemon'
const FIREWALL_ERRORS = Object.freeze([
  'firewall-backend is set to nftables:', 'running nft:', 'iptables not found', 'iptables failed:',
])
/** Kernel modules behind nft / iptables-nft and behind legacy iptables. */
const FIREWALL_MODULES = Object.freeze(['nf_tables', 'ip_tables'])
const SUBID_COUNT = 65_536
const SUBID_FLOOR = 100_000

const sysctlFile = key => `/etc/sysctl.d/99-kovo-${key.replaceAll('.', '-')}.conf`
const profileFile = name => `/etc/apparmor.d/${name}`
const moduleFile = name => `/etc/modules-load.d/kovo-${name}.conf`

/** Next free subordinate-id start after every existing `/etc/subuid` + `/etc/subgid` range. */
function nextSubidStart(...files) {
  let start = SUBID_FLOOR
  for (const text of files) {
    for (const line of (text ?? '').split('\n')) {
      const [, first, count] = line.trim().split(':')
      const end = Number(first) + Number(count)
      if (Number.isSafeInteger(end) && end > start) start = end
    }
  }
  return start
}

function hasSubidEntry(text, user, uid) {
  return (text ?? '').split('\n').some(line => {
    const owner = line.trim().split(':')[0]
    return owner === user || owner === uid
  })
}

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
 * Host prerequisites rootless Docker needs and only root can fix. Returns the root-fix script steps (empty when
 * none) plus human reasons, or a blocked result when no fix is known (no known package manager to install newuidmap or nft).
 */
export async function hostFixes(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const reasons = []
  /** @type {RootStep[]} */
  const steps = []
  if (!(await hasCommand(ctx, 'newuidmap')) || !(await hasCommand(ctx, 'newgidmap'))) {
    reasons.push('newuidmap/newgidmap are missing')
    const step = await packageStep(ctx, 'newuidmap',
      (pkg, manager) => `installs the system package ${pkg} (newuidmap, newgidmap) with ${manager}`)
    if (step !== null) steps.push(step)
    else {
      return {
        kind: 'blocked',
        reason: 'newuidmap/newgidmap are missing and Kovo does not know this distro\'s package manager.',
        remediation: [
          { title: 'Install the package providing newuidmap (uidmap, shadow-utils or shadow), then re-run setup', command: RESUME_COMMAND },
        ],
      }
    }
  }
  const firewall = await firewallToolFix(ctx)
  if (firewall.kind === 'blocked') return firewall
  reasons.push(...firewall.reasons)
  steps.push(...firewall.steps)
  const bus = await userBusFix(ctx, ident.uid)
  reasons.push(...bus.reasons)
  steps.push(...bus.steps)
  const [subuid, subgid] = await Promise.all([readOrNull(ctx, '/etc/subuid'), readOrNull(ctx, '/etc/subgid')])
  const subuidOk = hasSubidEntry(subuid, ident.user, ident.uid)
  const subgidOk = hasSubidEntry(subgid, ident.user, ident.uid)
  if (!subuidOk || !subgidOk) {
    reasons.push(`user ${ident.user} has no subordinate id range`)
    const start = nextSubidStart(subuid, subgid)
    const entry = `${ident.user}:${start}:${SUBID_COUNT}`
    const range = (what, file) => ({
      change: `adds a ${what} range (${SUBID_COUNT} ids) for your user ${ident.user} to ${file}`,
      undo: `delete the line ${entry} from ${file}`,
      lines: [`echo ${shQuote(entry)} >> ${file}`],
    })
    if (!subuidOk) steps.push(range('subuid', '/etc/subuid'))
    if (!subgidOk) steps.push(range('subgid', '/etc/subgid'))
  }
  for (const [path, key, value, effect] of SYSCTL_FIXES) {
    if ((await readOrNull(ctx, path))?.trim() !== '0') continue
    reasons.push(`${key} is 0`)
    const file = sysctlFile(key)
    steps.push({
      change: effect,
      undo: `delete ${file}, then restart`,
      lines: [`echo ${key}=${value} > ${file}`, `sysctl -w ${key}=${value}`],
    })
  }
  if ((await apparmorRestricted(ctx)) && !(await exists(ctx, profileFile(APPARMOR_PROFILE_NAME)))) {
    reasons.push('AppArmor blocks unprivileged user namespaces')
    steps.push(rootlesskitStep(p.rootlesskit))
  }
  const chromium = await chromiumFix(ctx)
  return { kind: 'fixes', reasons: [...reasons, ...chromium.reasons], steps: [...steps, ...chromium.steps] }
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

/** The root step installing nft on a host with no firewall tool (minimal RHEL-family images); no steps otherwise. */
async function firewallToolFix(ctx) {
  if ((await firewallTool(ctx)) !== null) return { kind: 'fixes', reasons: [], steps: [] }
  const missing = "no firewall tool (iptables or nft) is installed, and Docker needs one to keep Kovo's lab networks isolated"
  const step = await packageStep(ctx, 'nft',
    (pkg, manager) => `installs ${pkg} with ${manager}: lets Kovo's sandbox keep lab networks isolated`)
  if (step !== null) return { kind: 'fixes', reasons: [missing], steps: [step] }
  return {
    kind: 'blocked',
    reason: `This computer has a problem Kovo cannot fix itself: ${missing}. Kovo does not know this distro's package manager.`,
    remediation: [{ title: 'Install the package providing nft (usually nftables), then re-run setup', command: RESUME_COMMAND }],
  }
}

/**
 * The root step installing the user bus, when the systemd user manager will run the engine but has no unit for that bus
 * (stock Debian server images). No steps when Kovo knows no package for it: the engine then runs without container limits.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} uid
 * @returns {Promise<{ kind: 'fixes', reasons: string[], steps: RootStep[] }>}
 */
export async function userBusFix(ctx, uid) {
  const none = { kind: /** @type {const} */ ('fixes'), reasons: [], steps: [] }
  if ((await userBus(ctx, await runtimeDir(ctx, uid))).kind !== 'not_installed') return none
  const step = await packageStep(ctx, 'userBus',
    (pkg, manager) => `installs ${pkg} with ${manager}: lets Kovo's sandbox limit each container's memory and CPU`)
  if (step === null) return none
  const reason = "the D-Bus session bus Docker needs to limit each container's memory and CPU is not installed"
  return { ...none, reasons: [reason], steps: [step] }
}

/**
 * Why dockerd's log says it stopped, when that is its firewall: the root step that fixes it (a missing tool, or a
 * kernel module that is not loaded, the same two checks as Docker's rootless setup tool), a restart when the running
 * kernel's modules are gone, else a blocked result naming the firewall error. `other` when the last start failed for another reason.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} log
 */
export async function firewallFailure(ctx, log) {
  const fatal = log.split('\n').findLast(line => line.includes(DAEMON_FATAL))?.trim()
  if (fatal === undefined || !FIREWALL_ERRORS.some(text => fatal.includes(text))) return { kind: 'other' }
  const tool = await firewallToolFix(ctx)
  if (tool.kind === 'blocked' || tool.steps.length > 0) return tool
  const module = await firewallModule(ctx)
  const fix = await moduleFix(ctx, module, `loads firewall module ${module} at every start, to keep lab networks isolated`)
  if (fix.kind === 'restart_required') return fix
  if (fix.kind === 'step') {
    const reason = `Docker could not set up its firewall and the kernel module ${module} is not loaded`
    return { kind: 'fixes', reasons: [reason], steps: [fix.step] }
  }
  return {
    kind: 'blocked',
    reason: "Kovo's rootless Docker did not start because it could not set up the firewall that keeps lab networks isolated. " +
      `A firewall tool is installed, so installing packages will not fix it, and Kovo's root script has no fix for this error: ${fatal}`,
    remediation: [{ title: 'Show the user this firewall error; once the firewall works, re-run setup', command: RESUME_COMMAND }],
  }
}

/** @returns {Promise<string>} the kernel module the installed firewall tool needs */
async function firewallModule(ctx) {
  const [nft, legacy] = FIREWALL_MODULES
  if ((await firewallTool(ctx)) !== 'iptables') return nft
  const version = await run(ctx, 'sh', ['-c', 'iptables --version'], { ...ctx.env, PATH: systemPath(ctx) })
  return version.stdout.includes('legacy') ? legacy : nft
}

/**
 * What the sandbox needs to get kernel module `name`. Every root step that loads a module is built here: once a system
 * update has removed the running kernel's module folder (Arch replaces it in place), no script can load a module any
 * more, and only a restart helps.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} name
 * @param {string} change the plain words the user reads (one short line) @returns {Promise<ModuleFix>}
 */
async function moduleFix(ctx, name, change) {
  const release = (await run(ctx, 'uname', ['-r'])).stdout.trim()
  if (await kernelFilesGone(ctx, release)) {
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
  if (release === '' || (await exists(ctx, `/lib/modules/${release}`))) return false
  for (const other of await listDir(ctx, '/lib/modules')) {
    if (await exists(ctx, `/lib/modules/${other}/modules.dep`)) return true
  }
  return false
}

/** Is the kernel module loaded, or built into the running kernel? */
async function moduleAvailable(ctx, name, release) {
  if ((await readOrNull(ctx, '/proc/modules'))?.split('\n').some(line => line.split(' ')[0] === name)) return true
  return Boolean((await readOrNull(ctx, `/lib/modules/${release}/modules.builtin`))?.includes(`/${name}.ko`))
}

async function apparmorRestricted(ctx) {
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

/**
 * The distro's own package manager; null when Kovo knows none of the installed ones. os-release decides first, because
 * any distro can carry another's manager as an extra package. Its `ID` comes before the `ID_LIKE` families.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<PackageManager | null>}
 */
async function packageManager(ctx) {
  const installed = []
  for (const manager of PACKAGE_MANAGERS) if (await hasCommand(ctx, manager.name)) installed.push(manager)
  for (const id of await distroIds(ctx)) {
    const own = installed.find(manager => manager.distros.includes(id))
    if (own !== undefined) return own
  }
  return installed[0] ?? null
}

/**
 * Install the package providing `tool` with this host's package manager; null when Kovo does not know it. The script itself
 * records the package, and only when it was missing before and is there after: only the script knows who added it.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {RootTool} tool
 * @param {(pkg: string, manager: string) => string} change the plain words the user reads (one short line)
 * @returns {Promise<RootStep | null>}
 */
async function packageStep(ctx, tool, change) {
  const manager = await packageManager(ctx)
  if (manager === null) return null
  const pkg = manager.packages[tool]
  const root = await rootRunner(ctx)
  const ledger = `${manager.name}:${pkg}`
  const record = `echo ${ledger} >> ${shQuote(linuxPaths(ctx.homedir).rootLedger)}`
  return {
    change: change(pkg, manager.name),
    undo: removeStep(root, manager, pkg),
    lines: [
      `kovo_had=yes; ${manager.installed(pkg)} || kovo_had=no`,
      `kovo_record() { if [ "$kovo_had" = no ] && ${manager.installed(pkg)}; then ${record} || :; fi; }`,
      ...manager.install(pkg),
      'kovo_record',
    ],
    ledger,
  }
}

/** @param {Awaited<ReturnType<typeof rootRunner>>} root @param {PackageManager} manager @param {string} pkg */
const removeStep = (root, manager, pkg) => `run \`${root.command(manager.remove(pkg))}\` if nothing else needs it`

/** "(1) a; (2) b" @param {string[]} items */
const numbered = items => items.map((item, i) => `(${i + 1}) ${item}`).join('; ')

/**
 * Write the one root-fix script and hand it to the human ({@link rootRunner}). The message and `script.changes` come from
 * the same steps as the script, so they always say what it does. The same script still on disk means it was offered before
 * and the need is still there ({@link dropOfferedScript} removes it once the sandbox works).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
export async function needsHuman(ctx, reasons, steps) {
  const user = (await identity(ctx)).user
  const p = linuxPaths(ctx.homedir)
  const script = ['#!/bin/sh', '# One-time root setup so Kovo can run its sandbox without sudo.', 'set -eu',
    ...steps.flatMap(step => [`# ${step.change}`, ...step.lines]), ''].join('\n')
  const again = (await readOrNull(ctx, p.enableScript)) === script ? ' If the script printed an error, show it to your agent.' : ''
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.enableScript, script, { mode: 0o700 })
  // Made here, so it stays the user's file when the root script appends to it.
  if (steps.some(step => step.ledger !== undefined) && !(await exists(ctx, p.rootLedger))) await ctx.fs.writeFile(p.rootLedger, '')
  ctx.log(`linux runtime: wrote ${p.enableScript} (${reasons.join('; ')})`)
  const root = await rootRunner(ctx)
  const command = root.command(`sh ${shQuote(p.enableScript)}`)
  const fix = `Run \`${command}\` (${root.how}) to allow Kovo's sandbox, then run \`${RESUME_COMMAND}\`.`
  const kvm = await kvmGroupRoute(ctx, user)
  await recordKvmGroupAsk(ctx, user)
  return {
    kind: 'needs_human',
    reason:
      `The sandbox needs a one-time system change: ${reasons.join('; ')}. The script makes only the changes ` +
      `Kovo's sandbox needs: ${numbered(steps.map(s => s.change))}. To undo them later: ${numbered(steps.map(s => s.undo))}.${again}`,
    script: { changes: steps.map(({ change, undo }) => ({ change, undo })) },
    action: fix,
    resumeCommand: RESUME_COMMAND,
    // Its command works only after an admin step and a new login, so it never leads.
    later: kvm.kind === 'kvm_group'
      ? [{ title: `Instead of the script, only after an admin step and a new login: ${kvm.title}`, command: kvm.command }]
      : [],
  }
}

/** The sandbox works: the root script did its job, so a later need is a new one. @param {import('./linux.mjs').RuntimeCtx} ctx */
export async function dropOfferedScript(ctx) {
  const { enableScript } = linuxPaths(ctx.homedir)
  if (await exists(ctx, enableScript)) await ctx.fs.rm(enableScript, { recursive: true, force: true })
}

/**
 * The packages Kovo's root script added that are still installed.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<{ manager: PackageManager, pkg: string }[]>}
 */
async function addedPackages(ctx) {
  const added = []
  for (const entry of new Set((await readOrNull(ctx, linuxPaths(ctx.homedir).rootLedger))?.split('\n'))) {
    const [name, pkg] = entry.split(':')
    const manager = PACKAGE_MANAGERS.find(known => known.name === name)
    if (manager === undefined || !Object.values(manager.packages).includes(pkg)) continue
    if ((await run(ctx, 'sh', ['-c', manager.installed(pkg)])).code === 0) added.push({ manager, pkg })
  }
  return added
}

/**
 * Root-owned leftovers from Kovo's enable-sandbox.sh, as one script outside `~/.kovo`. Packages are only named, and left
 * commented out in the script: other software may depend on them, so alone they need no script and no admin.
 * @returns {Promise<RootFollowUp>}
 */
export async function writeRootUninstall(ctx) {
  const p = linuxPaths(ctx.homedir)
  const leftovers = []
  const lines = []
  for (const name of [APPARMOR_PROFILE_NAME, CHROMIUM_PROFILE_NAME]) {
    const file = profileFile(name)
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`apparmor_parser -R ${file} || true`, `rm -f ${file}`)
  }
  for (const [, key] of SYSCTL_FIXES) {
    const file = sysctlFile(key)
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`rm -f ${file}`)
  }
  for (const file of FIREWALL_MODULES.map(moduleFile)) {
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`rm -f ${file}`)
  }
  const root = await rootRunner(ctx)
  const packages = []
  for (const { manager, pkg } of await addedPackages(ctx)) {
    packages.push({ name: pkg, remove: removeStep(root, manager, pkg) })
    lines.push(`# ${manager.remove(pkg)}  # uncomment if nothing else needs it`)
  }
  if (leftovers.length === 0) {
    await ctx.fs.rm(p.uninstallRootScript, { recursive: true, force: true })
    return { kind: 'none', packages }
  }
  const script = ['#!/bin/sh', '# Remove the system changes Kovo\'s one-time root setup made.', 'set -eu', ...lines, ''].join('\n')
  await ctx.fs.writeFile(p.uninstallRootScript, script, { mode: 0o700 })
  const command = root.command(`sh ${shQuote(p.uninstallRootScript)}`)
  return { kind: 'needs_root', script: p.uninstallRootScript, command, how: root.how, leftovers, packages }
}
