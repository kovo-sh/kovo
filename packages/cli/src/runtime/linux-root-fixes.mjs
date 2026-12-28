// One-time root fixes for the Linux rootless runtime: the single root script (uidmap, nftables, the user bus, subordinate ids,
// userns sysctls, container limits for the user's session, the rootlesskit and scoped Chromium AppArmor profiles) Kovo hands
// to the human, its package ledger, and the root
// uninstall script for those leftovers. Kovo never runs sudo itself.
import {
  APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_NAME, CHROMIUM_PROFILE_PATH, chromiumProfileLines, profileLines,
} from './chromium-userns.mjs'
import { canMap, idNamespace } from './linux-container.mjs'
import { DELEGATE_FILE, delegateFiles } from './linux-delegate.mjs'
import {
  APPARMOR_PROFILE_NAME, distroIds, exists, hasCommand, identity, linuxPaths, listDir, readOrNull, RESUME_COMMAND, rootRunner,
  run, runtimeDir, shQuote, systemPath,
} from './linux-host.mjs'
import { kvmAccess, probeKvm, recordKvmGroupAsk } from './linux-kvm.mjs'
import { startedSinceChange } from './linux-restart.mjs'
import { cannotScan, limitNames } from '../container-limits.mjs'
import {
  engineCgroups, engineLimits, kvmGroupRoute, limitDelegation, sessionRuns, USER_BUS_HINT, userBus,
} from './linux-session.mjs'
import { DOCKER_GROUP_POWER, installedDockerGap, joinDockerGroup } from './linux-system-docker.mjs'
import { insideWsl2 } from './wsl-guest.mjs'

/**
 * @typedef {import('./linux.mjs').RootFollowUp} RootFollowUp
 * @typedef {{ change: string, undo: string, lines: string[], ledger?: string }} RootStep one change of the root script:
 *   its shell `lines` with the plain words the user reads before running them, and how to undo it (each a short phrase);
 *   a step that installs a package also has its `<manager>:<package>` ledger entry
 * @typedef {{ kind: 'step', step: RootStep } | { kind: 'no_step' } | HostBlocked
 *   | Extract<import('./linux.mjs').InstallResult, { kind: 'restart_required' }>} ModuleFix `no_step`: the module is there, or
 *   Kovo's script already loads it at every start; `blocked`: the restart it needs already happened and did not help
 * @typedef {'newuidmap' | 'nft' | 'userBus'} RootTool what the root script can install: a missing program, or the systemd
 *   user units of the D-Bus session bus
 * @typedef {{ kind: 'fixes', reasons: string[], steps: RootStep[] }} HostFixes what the root script can fix (no steps: nothing)
 * @typedef {{ kind: 'blocked', reason: string, remediation: import('./linux.mjs').Remediation[], reasons: string[],
 *   steps: RootStep[], because?: 'no_systemd' }} HostBlocked something Kovo's root script cannot fix; `reasons` and `steps` are
 *   the rest, which it can. `because`: {@link import('./linux.mjs').InstallResult}
 * @typedef {{ reasons: string[], steps: RootStep[], missing: RootTool[] }} ToolNeed `missing`: Kovo knows no package manager
 *   here, so an administrator has to install these by hand
 * @typedef {'writable' | 'ostree' | 'read_only'} SystemFiles how packages get into /usr: the normal way, as a layer that
 *   rpm-ostree adds to a read-only system image, or in no way Kovo knows
 * @typedef {{ name: string, installsOn: Exclude<SystemFiles, 'read_only'>, distros: string[],
 *   packages: Record<RootTool, string>, install: (pkg: string) => string[],
 *   remove: (pkg: string) => string, installed: (pkg: string) => string }} PackageManager `name` is its command, `distros`
 *   the os-release ids whose own manager it is, `packages` the package providing each tool, `remove` the undo command (it
 *   asks before removing),
 *   `installed` the shell test that the package is there
 */

/** What the root script says before it installs a package: every package manager waits here for the one that runs now. */
const WAITS_FOR_UPDATES = 'Kovo: waiting for this computer to finish its own updates, if it is installing any. This can take several minutes.'

/** Shell: wait, for as long as it takes, while `busy` succeeds. @param {string} busy */
const waitWhile = busy => `while ${busy}; do sleep 2; done`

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
    installsOn: 'writable',
    distros: ['arch'],
    packages: { newuidmap: 'shadow', nft: 'nftables', userBus: 'dbus' },
    // Never `-Sy <pkg>`: Arch does not support partial upgrades, and a full `-Syu` is the user's decision.
    // pacman has no option to wait: it fails while the lock file exists (`_alpm_handle_lock`, lib/libalpm/handle.c). Whoever
    // made the file keeps it open, so one that a crash left behind is not waited for, and pacman says what to do about it.
    install: pkg => hinted(
      `${waitWhile("ls -l /proc/[0-9]*/fd 2>/dev/null | grep -q ' /var/lib/pacman/db.lck$'")}\npacman -S --noconfirm ${pkg}`,
      `Kovo: could not install package ${pkg}. If the package list is out of date, update the whole system ` +
        'as root (pacman -Syu). If that update installed a new kernel, restart the computer. Then re-run this script.'),
    remove: pkg => `pacman -R ${pkg}`,
    installed: pkg => `pacman -Q ${pkg} >/dev/null 2>&1`,
  },
  {
    name: 'zypper',
    installsOn: 'writable',
    distros: ['opensuse', 'suse', 'sles'],
    // Tumbleweed splits newuidmap out of `shadow`, but `shadow` requires a package that has it.
    packages: { newuidmap: 'shadow', nft: 'nftables', userBus: 'dbus-1' },
    // zypper also exits non-zero when it installed the package but skipped a broken repository: a new script then goes on.
    // libzypp (zypp/ZYppFactory.cc): it gives up at once on a lock, and a negative ZYPP_LOCK_TIMEOUT waits forever.
    install: pkg => hinted(`export ZYPP_LOCK_TIMEOUT=-1\nzypper --non-interactive install ${pkg}`,
      `Kovo: zypper reported a problem installing package ${pkg}. Check the repositories (zypper refresh, as root), ` +
        `then run ${RESUME_COMMAND} again as your normal user.`),
    remove: pkg => `zypper remove ${pkg}`,
    installed: rpmInstalled,
  },
  {
    name: 'apt-get',
    installsOn: 'writable',
    distros: ['debian', 'ubuntu'],
    packages: { newuidmap: 'uidmap', nft: 'nftables', userBus: 'dbus-user-session' },
    // `DPkg::Lock::Timeout=-1` waits for dpkg's locks without a limit (apt-pkg/deb/debsystem.cc, `GetLockMaybeWait`). It does
    // not cover the lock of the package lists, which `apt-get update` takes (apt-pkg/acquire.cc, `pkgAcquire::GetLock`), so the
    // script waits for that one itself: proc_locks(5) lists each held lock with its file's inode.
    install: pkg => hinted([
      waitWhile('kovo_lock=$(stat -c %i /var/lib/apt/lists/lock 2>/dev/null) && grep -q ":$kovo_lock " /proc/locks'),
      'apt-get update',
      `apt-get install -y -o DPkg::Lock::Timeout=-1 ${pkg}`,
    ].join('\n'), `Kovo: could not install package ${pkg}. The apt-get output above says why. If it names a package source, ` +
      'check the apt sources (/etc/apt/sources.list*). Then re-run this script.'),
    remove: pkg => `apt-get remove ${pkg}`,
    // `dpkg -s` alone also succeeds for a removed package whose configuration files are still there.
    installed: pkg => `dpkg -s ${pkg} 2>/dev/null | grep -q '^Status: install ok installed'`,
  },
  {
    name: 'dnf',
    installsOn: 'writable',
    distros: ['fedora', 'rhel', 'centos'],
    packages: { newuidmap: 'shadow-utils', nft: 'nftables', userBus: 'dbus-broker' },
    // dnf waits by itself: dnf 4 unless `exit_on_lock` is set (dnf.conf(5), default False), dnf 5 always (dnf5/context.cpp).
    install: pkg => [`dnf install -y ${pkg}`],
    remove: pkg => `dnf remove ${pkg}`,
    installed: rpmInstalled,
  },
  {
    // Commands from Gentoo's own documentation:
    // - emerge(1), https://dev.gentoo.org/~zmedico/portage/doc/man/emerge.1.html: `--ask=n` wins over an `--ask` in the
    //   user's EMERGE_DEFAULT_OPTS; `--depclean <package>` removes it only when no installed package needs it.
    // - https://wiki.gentoo.org/wiki/Handbook:AMD64/Installation/Base: `emerge-webrsync` fetches the package list (the
    //   Gentoo repository), which a fresh image does not have.
    // - https://wiki.gentoo.org/wiki/Gentoo_Binary_Host_Quickstart: a binary package host is set up in
    //   /etc/portage/binrepos.conf (new installs come with it). `--getbinpkg` uses it for this one command and compiles
    //   what it does not have. Kovo never writes that file or make.conf.
    name: 'emerge',
    installsOn: 'writable',
    distros: ['gentoo'],
    packages: { newuidmap: 'sys-apps/shadow', nft: 'net-firewall/nftables', userBus: 'sys-apps/dbus' },
    install: pkg => hinted([
      '[ -e "$(portageq get_repo_path / gentoo 2>/dev/null)/profiles/repo_name" ] || emerge-webrsync',
      "if grep -rqs '^[[:space:]]*sync-uri' /etc/portage/binrepos.conf; then kovo_bin=--getbinpkg; else kovo_bin=; fi",
      `emerge --ask=n $kovo_bin ${pkg}`,
    ].join('\n'), `Kovo: could not install package ${pkg}. The emerge output above says why. Fix that as root, then re-run this script.`),
    remove: pkg => `emerge --ask --depclean ${pkg}`,
    installed: pkg => `portageq has_version / ${pkg} >/dev/null 2>&1`,
  },
  {
    // Fedora's own documentation (Silverblue and the other Atomic Desktops):
    // - https://docs.fedoraproject.org/en-US/fedora-silverblue/technical-information/: /usr is read-only, /etc is writable.
    // - https://docs.fedoraproject.org/en-US/fedora-silverblue/getting-started/: `rpm-ostree install` adds a package with its
    //   standard Fedora name; `--apply-live` also applies it to the running system, else it needs a restart.
    // rpm-ostree(1), https://github.com/coreos/rpm-ostree/blob/main/man/rpm-ostree.xml: `--idempotent` accepts a package that
    // was requested before, `--allow-inactive` one that the image already has; `uninstall` makes a new deployment, which
    // the next start uses.
    name: 'rpm-ostree',
    installsOn: 'ostree',
    distros: ['fedora', 'rhel', 'centos'],
    packages: { newuidmap: 'shadow-utils', nft: 'nftables', userBus: 'dbus-broker' },
    // It has no option to wait: a second change fails with "Transaction in progress" (rpmostreed-sysroot.cxx). Its status
    // says `State: busy` until the running one ends (rpmostree-builtin-status.cxx).
    install: pkg => [waitWhile("rpm-ostree status | grep -q '^State: busy'"),
      `rpm-ostree install --idempotent --allow-inactive --apply-live ${pkg}`],
    remove: pkg => `rpm-ostree uninstall ${pkg}`,
    installed: rpmInstalled,
  },
])

/**
 * What the sandbox needs from the distro: why (`missing`), the program an administrator looks for when Kovo knows no
 * package manager here, and the plain words for the root step that installs it (one short line).
 * @type {Readonly<Record<RootTool, { missing: string, program: string, change: (pkg: string, manager: string) => string }>>}
 */
const TOOLS = Object.freeze({
  newuidmap: {
    missing: 'newuidmap/newgidmap are missing',
    program: 'newuidmap and newgidmap',
    change: (pkg, manager) => `installs the system package ${pkg} (newuidmap, newgidmap) with ${manager}`,
  },
  nft: {
    missing: "no firewall tool (iptables or nft) is installed, and Docker needs one to keep Kovo's lab networks isolated",
    program: 'nft',
    change: (pkg, manager) => `installs ${pkg} with ${manager}: lets Kovo's sandbox keep lab networks isolated`,
  },
  userBus: {
    missing: "the D-Bus session bus Docker needs to limit each container's memory and CPU is not installed",
    program: 'the systemd user unit dbus.socket',
    change: (pkg, manager) => `installs ${pkg} with ${manager}: lets Kovo's sandbox limit each container's memory and CPU`,
  },
})

/** A package name without its Gentoo category. @param {string} pkg */
const shortName = pkg => pkg.split('/').at(-1)

/** The names the package providing `tool` has on the distros Kovo knows. @param {RootTool} tool */
const usualPackages = tool =>
  [...new Set(PACKAGE_MANAGERS.map(manager => shortName(manager.packages[tool])))].join(', ')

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
const TUN_MODULE = 'tun'
/** Every module the root script can load. */
const ROOT_MODULES = Object.freeze([...FIREWALL_MODULES, TUN_MODULE])
/** Through this device the sandbox gets its network. */
const TUN_DEVICE = '/dev/net/tun'
/** Exists only while systemd runs the computer: sd_booted(3) looks at the same folder. */
const SYSTEMD_RUNS = '/run/systemd/system'
/** The root script's last line. It cannot know who runs setup: an agent, or a person in a terminal. */
const SCRIPT_DONE = 'Kovo: done. Go back to your coding agent. (No agent? Run kovo setup again.)'
/** The last line of the script that undoes it. */
const UNDO_DONE = 'Kovo: done. The system changes of Kovo setup are removed, and so is this script.'
const SUBID_COUNT = 65_536
const SUBID_FLOOR = 100_000

const sysctlFile = key => `/etc/sysctl.d/99-kovo-${key.replaceAll('.', '-')}.conf`
const profileFile = name => `/etc/apparmor.d/${name}`
/** Where the installed kernels have their modules, one folder each. */
const MODULES_DIR = '/lib/modules'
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

/** The subordinate ids of the user in this file; without any, the range Kovo's script would add. */
function subidRanges(text, user, uid, start) {
  const own = (text ?? '').split('\n').map(line => line.trim().split(':')).filter(([owner]) => owner === user || owner === uid)
  return own.length === 0
    ? [{ first: start, count: SUBID_COUNT }]
    : own.map(([, first, count]) => ({ first: Number(first), count: Number(count) }))
}

/**
 * Inside a container that does not have the ids the sandbox needs, `newuidmap` always fails, whatever root changes in there.
 * Null when they are there, or when Kovo can use its VM instead.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {Parameters<typeof canMap>[1]} wanted @returns {Promise<HostBlocked | null>}
 */
async function containerBlocked(ctx, wanted) {
  const ids = await idNamespace(ctx)
  if (ids.kind === 'every_id' || canMap(ids, wanted) || (await kvmAccess(ctx.fs)).kind === 'usable') return null
  return {
    kind: 'blocked',
    reason: `Kovo runs inside ${ids.where}, and this container does not allow the user ids Kovo's sandbox needs. ` +
      'Nothing that is changed inside the container can fix that.',
    // No command to continue with: run in here, it would only end here again.
    remediation: [{
      title: 'Run setup in a normal terminal of this computer instead, outside this container: `kovo setup`. ' +
        'A coding agent that runs setup has to run outside the container too',
      command: null,
    }],
    reasons: [],
    steps: [],
  }
}

/**
 * Without systemd a rootless Docker runs, but it cannot limit containers, so no scan could start after all the root steps.
 * A Docker of the whole computer can, so one that is installed only has to answer. Null when systemd runs this computer.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} user @returns {Promise<HostBlocked | null>}
 */
async function systemdBlocked(ctx, user) {
  if (await exists(ctx, SYSTEMD_RUNS)) return null
  const docker = await installedDockerGap(ctx, user)
  if (docker !== null) return onlyUserCan(docker.reason, docker.title)
  const why = cannotScan('systemd does not run it, and without systemd Docker cannot limit containers unless it is installed for the ' +
    'whole computer. Every scan worker needs these limits')
  const kvm = await probeKvm(ctx)
  if (kvm.kind === 'kvm') {
    const remediation = [{ title: 'Use the Kovo VM, which works on this computer', command: 'kovo setup --runtime vm --json' }]
    return { kind: 'blocked', reason: why, remediation, reasons: [], steps: [], because: 'no_systemd' }
  }
  if (await insideWsl2(ctx)) {
    return {
      kind: 'blocked',
      reason: `${why} WSL can run this Linux with systemd.`,
      remediation: [
        {
          title: 'Have an administrator of this Linux put `systemd=true` under `[boot]` in /etc/wsl.conf, then run `wsl --shutdown` ' +
            'in Windows (it stops every WSL distro) and open this Linux again',
          command: null,
        },
        { title: 'Then continue setup', command: RESUME_COMMAND },
      ],
      reasons: [],
      steps: [],
      because: 'no_systemd',
    }
  }
  return {
    kind: 'blocked',
    reason: `${why} There are two ways out: (1) turn on or allow KVM, so that Kovo can use its own VM; (2) install Docker for the ` +
      `whole computer, which Kovo then reuses. ${DOCKER_GROUP_POWER}.`,
    remediation: [
      { title: `Either turn on or allow KVM, so that Kovo can use its own VM. ${kvm.reason.replace(/\.$/, '')}`, command: null },
      {
        title: 'Or have an administrator install Docker for the whole computer, start its service now, set it to start at every ' +
          `start of this computer, and ${joinDockerGroup(user)}`,
        command: null,
      },
      { title: 'When one of the two is done, continue setup', command: RESUME_COMMAND },
    ],
    reasons: [],
    steps: [],
    because: 'no_systemd',
  }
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
 * Host prerequisites rootless Docker needs and only root can fix: everything that is missing, in one result. Returns the
 * root-fix script steps (empty when none) plus human reasons, or a blocked result when an administrator has to install
 * programs by hand (no known package manager, or a read-only system) or no step made here can help (inside a container, or
 * without systemd).
 * `kovo setup` and `kovo doctor` both read it.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {{ user: string, uid: string }} ident
 * @returns {Promise<HostFixes | HostBlocked>}
 */
export async function hostFixes(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const [subuid, subgid] = await Promise.all([readOrNull(ctx, '/etc/subuid'), readOrNull(ctx, '/etc/subgid')])
  const start = nextSubidStart(subuid, subgid)
  const inContainer = await containerBlocked(ctx, {
    uids: subidRanges(subuid, ident.user, ident.uid, start), gids: subidRanges(subgid, ident.user, ident.uid, start),
  })
  if (inContainer !== null) return inContainer
  const noSystemd = await systemdBlocked(ctx, ident.user)
  if (noSystemd !== null) return noSystemd
  const hasUidmap = (await hasCommand(ctx, 'newuidmap')) && (await hasCommand(ctx, 'newgidmap'))
  const needs = [
    hasUidmap ? NO_NEED : await toolNeed(ctx, 'newuidmap'),
    await firewallToolNeed(ctx),
    await userBusNeed(ctx, ident.uid),
  ]
  const reasons = needs.flatMap(need => need.reasons)
  const steps = needs.flatMap(need => need.steps)
  const missing = needs.flatMap(need => need.missing)
  const subuidOk = hasSubidEntry(subuid, ident.user, ident.uid)
  const subgidOk = hasSubidEntry(subgid, ident.user, ident.uid)
  if (!subuidOk || !subgidOk) {
    reasons.push(`user ${ident.user} has no subordinate id range`)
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
  const limits = await limitsFix(ctx, ident.uid)
  if (limits.kind === 'blocked') return limits
  const chromium = await chromiumFix(ctx)
  reasons.push(...limits.reasons, ...chromium.reasons)
  steps.push(...limits.steps, ...chromium.steps)
  if (!(await exists(ctx, TUN_DEVICE))) {
    const tun = await moduleFix(ctx, TUN_MODULE, `loads the kernel module ${TUN_MODULE} at every start: the sandbox's network needs it`)
    if (tun.kind === 'restart_required') return onlyUserCan(tun.reason, 'Restart the computer')
    if (tun.kind === 'blocked') return tun
    if (tun.kind === 'step') {
      reasons.push(`the kernel module ${TUN_MODULE} is not loaded`)
      // Last: a module that does not load stops the script, and by then the other changes are made.
      steps.push(tun.step)
    }
  }
  // Without a known package for the user bus the engine still starts: setup then says what is wrong ({@link limitsGap}).
  return missing.some(tool => tool !== 'userBus') ? installByHand(ctx, missing, reasons, steps) : { kind: 'fixes', reasons, steps }
}

/**
 * What this user's session needs so that a rootless engine can limit containers. Blocked when no setting can help: the
 * computer does not have the controller, or it has Kovo's setting and another one overrides it. Kovo's setting without its
 * effect asks for one restart.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} uid @returns {Promise<HostFixes | HostBlocked>}
 */
async function limitsFix(ctx, uid) {
  const given = await limitDelegation(ctx, uid)
  switch (given.kind) {
    case 'delegated':
    // Lingering may still bring the user manager up, and an engine can start without either: `limitsGap` asks it then.
    case 'no_user_manager':
    case 'no_cgroup_v2':
      return { kind: 'fixes', reasons: [], steps: [] }
    case 'absent':
      return onlyUserCan(
        cannotScan(`its Linux kernel or its container has no cgroup controller to limit: ${limitNames(given.missing)}. ` +
          'Every scan worker needs these limits'),
        'Use a computer or a Linux kernel with the cgroup v2 controllers cpu, memory and pids',
      )
    case 'not_delegated': {
      const names = limitNames(given.missing)
      if (await exists(ctx, DELEGATE_FILE)) {
        if (await startedSinceChange(ctx, DELEGATE_FILE)) return delegateOverridden(ctx, uid, names)
        return onlyUserCan(
          `${DELEGATE_FILE} allows your user session to limit containers (${names}), but this computer has not applied it yet.`,
          'Restart this computer',
        )
      }
      const step = {
        change: `lets user sessions limit their containers (${names}; a systemd setting)`,
        undo: `delete ${DELEGATE_FILE}`,
        lines: [
          `mkdir -p ${DELEGATE_FILE.slice(0, DELEGATE_FILE.lastIndexOf('/'))}`,
          `printf '[Service]\\nDelegate=cpu cpuset io memory pids\\n' > ${DELEGATE_FILE}`,
          'systemctl daemon-reload',
        ],
      }
      const reason = `systemd does not let your user session limit containers (${names}), and every scan worker needs these limits`
      return { kind: 'fixes', reasons: [reason], steps: [step] }
    }
    default:
      throw new Error(`unhandled limit delegation: ${JSON.stringify(given)}`)
  }
}

/**
 * This computer started with Kovo's setting and still does not give the user session these controllers: another systemd
 * setting wins, and the user is told in which file.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} uid @param {string} names @returns {Promise<HostBlocked>}
 */
async function delegateOverridden(ctx, uid, names) {
  const unit = `user@${uid}.service`
  const { winner, others } = await delegateFiles(ctx, unit)
  const reload = 'then run `systemctl daemon-reload` as root'
  const blockedBy = (what, title) => onlyUserCan(
    cannotScan(`${DELEGATE_FILE} allows your user session to limit containers (${names}), but ${what}. Every scan worker needs ` +
      'these limits, and another restart does not help'),
    title,
  )
  if (winner !== null) {
    return blockedBy(`the systemd setting in ${winner} overrides it`,
      `Have an administrator of this computer take the \`Delegate=\` line out of ${winner}, ${reload}`)
  }
  const where = others.length === 0 ? '' : ` systemd also reads for ${unit}: ${others.join(', ')}`
  return blockedBy(`another systemd setting overrides it.${where}`,
    `Have an administrator of this computer find the setting that overrides it (\`systemctl cat ${unit} user-${uid}.slice ` +
      `user.slice\` prints the files; look for \`Delegate=\` and \`DisableControllers=\`), remove it, ${reload}`)
}

/** @param {string} reason @param {string} title what only the user can do @returns {HostBlocked} */
const onlyUserCan = (reason, title) => ({ kind: 'blocked', reason, remediation: userThenSetup(title), reasons: [], steps: [] })

/**
 * Why the running engine cannot limit containers, and what helps. `none`: it can, or does not say (then the scan worker
 * check decides). `restart`: this computer is ready for limits now, and the engine reads that only when it starts.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {{ code: number, stdout: string }} info the `CGROUP_INFO_ARGS` result
 * @param {readonly string[]} dirs runtime dirs whose `bus` the engine can use
 * @returns {Promise<{ kind: 'none' } | HostFixes | HostBlocked | { kind: 'restart', names: string }>}
 */
export async function limitsGap(ctx, info, dirs) {
  const limits = engineLimits(info)
  if (limits.kind !== 'off') return { kind: 'none' }
  const names = limitNames(limits.off)
  const cgroups = await engineCgroups(ctx, info, dirs)
  if (cgroups.kind === 'rootful' || cgroups.kind === 'unknown') {
    return onlyUserCan(
      cannotScan(`its Docker engine reports that it cannot limit: ${names}. Every scan worker needs these limits`),
      'Use a Linux kernel with the cgroup controllers cpu, memory and pids (`docker info` lists what is missing as warnings)',
    )
  }
  const { uid } = await identity(ctx)
  const [fix, bus] = [await limitsFix(ctx, uid), await userBusNeed(ctx, uid)]
  if (fix.kind === 'blocked') return fix
  const steps = [...bus.steps, ...fix.steps]
  if (steps.length > 0) return { kind: 'fixes', reasons: [...bus.reasons, ...fix.reasons], steps }
  const delegation = await limitDelegation(ctx, uid)
  if (delegation.kind === 'no_cgroup_v2') {
    return onlyUserCan(
      cannotScan(`it does not use cgroup v2, which Docker needs to limit containers (${names}) without root. Every scan worker ` +
        'needs these limits'),
      'Start this computer with cgroup v2 (kernel option `systemd.unified_cgroup_hierarchy=1`)',
    )
  }
  if (delegation.kind === 'no_user_manager' || !(await sessionRuns(ctx, uid, await runtimeDir(ctx, uid)))) {
    return onlyUserCan(
      cannotScan(`Docker runs without a systemd user session, so it cannot limit containers (${names}). Every scan worker needs ` +
        'these limits'),
      `Log in to this account directly (on the computer or over SSH, not with \`su\` or \`sudo\`). ${USER_BUS_HINT}`,
    )
  }
  return { kind: 'restart', names }
}

/**
 * What only the user can do comes first and has no command; continuing setup is the step after it.
 * @param {string} title @returns {import('./linux.mjs').Remediation[]}
 */
export const userThenSetup = title => [
  { title, command: null },
  { title: 'When that is done, continue setup', command: RESUME_COMMAND },
]

/** @type {ToolNeed} */
const NO_NEED = Object.freeze({ reasons: [], steps: [], missing: [] })

/** What a missing `tool` needs: the root step that installs it, or an administrator. @returns {Promise<ToolNeed>} */
async function toolNeed(ctx, tool) {
  const step = await packageStep(ctx, tool, TOOLS[tool].change)
  return step === null ? { ...NO_NEED, missing: [tool] } : { reasons: [TOOLS[tool].missing], steps: [step], missing: [] }
}

/**
 * Kovo knows no package manager here, or none that can install on a read-only system: one result with every program an
 * administrator has to install and, for the root script, everything else. The firewall's kernel module joins it, so that it is no surprise after the install.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {RootTool[]} missing @param {string[]} reasons
 * @param {RootStep[]} steps @returns {Promise<HostBlocked>}
 */
async function installByHand(ctx, missing, reasons, steps) {
  const module = await firewallModule(ctx)
  const fix = await firewallModuleFix(ctx, module)
  const loads = fix.kind === 'step' ? { reasons: [`the kernel module ${module} is not loaded`], steps: [fix.step] } : NO_NEED
  const programs = numbered(missing.map(tool => `${TOOLS[tool].program} (usual package names: ${usualPackages(tool)})`))
  const readOnly = (await systemFiles(ctx)) === 'read_only'
  const why = readOnly
    ? 'The system files of this computer (/usr) are read-only, so Kovo cannot install packages the normal way, and'
    : "Kovo does not know this distro's package manager, so"
  const how = readOnly ? 'in the way this system adds software' : 'with its package manager'
  return {
    kind: 'blocked',
    reason: `This computer has a problem Kovo cannot fix itself: ${missing.map(tool => TOOLS[tool].missing).join('; ')}. ` +
      `${why} an administrator of this computer has to install: ${programs}.`,
    remediation: userThenSetup(`Ask an administrator of this computer to install these ${how}: ${programs}`),
    reasons: [...reasons, ...loads.reasons],
    // Last: a module that does not load stops the script, and by then the other changes are made.
    steps: [...steps, ...loads.steps],
  }
}

/**
 * A {@link HostBlocked} as the plain result of a check that writes nothing (`detect`, `kovo doctor`).
 * @param {HostBlocked} found @returns {Extract<import('./linux.mjs').DetectResult, { kind: 'blocked' }>}
 */
export function describeBlocked({ reason, remediation, reasons, because }) {
  const more = reasons.length === 0 ? '' : ` Also needed, with one root script that Kovo setup writes: ${reasons.join('; ')}.`
  return { kind: 'blocked', reason: `${reason}${more}`, remediation, ...(because === undefined ? {} : { because }) }
}

/**
 * A {@link HostBlocked} for setup: the root script for the parts it can do comes right after what only the
 * administrator can do, so both are one visit.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {HostBlocked} found
 * @returns {Promise<Extract<import('./linux.mjs').InstallResult, { kind: 'blocked' }>>}
 */
export async function blockedWithScript(ctx, found) {
  const { reason, remediation: [byHand, ...after], reasons, steps } = found
  if (steps.length === 0) return describeBlocked(found)
  const { root, command, about, script } = await writeRootScript(ctx, reasons, steps)
  return {
    kind: 'blocked',
    reason: `${reason} The sandbox also needs a one-time system change: ${about}`,
    remediation: [byHand, { title: `Then run \`${command}\` (${root.how}) to allow Kovo's sandbox`, command: null }, ...after],
    script,
  }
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

/** What a host with no firewall tool (minimal RHEL-family images) needs. @returns {Promise<ToolNeed>} */
const firewallToolNeed = async ctx => ((await firewallTool(ctx)) === null ? toolNeed(ctx, 'nft') : NO_NEED)

/** The user bus, when the systemd user manager will run the engine but has no unit for that bus. @returns {Promise<ToolNeed>} */
const userBusNeed = async (ctx, uid) =>
  ((await userBus(ctx, await runtimeDir(ctx, uid))).kind === 'not_installed' ? toolNeed(ctx, 'userBus') : NO_NEED)

/**
 * The root step installing the user bus, when it is missing (stock Debian server images). No steps when Kovo knows no
 * package for it: the engine then starts without container limits, and {@link limitsGap} says so.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} uid @returns {Promise<HostFixes>}
 */
export async function userBusFix(ctx, uid) {
  const { reasons, steps } = await userBusNeed(ctx, uid)
  return { kind: 'fixes', reasons, steps }
}

/**
 * Why dockerd's log says it stopped, when that is its firewall: the root step that fixes it (a missing tool, or a
 * kernel module that is not loaded, the same two checks as Docker's rootless setup tool), a restart when the running
 * kernel's modules are gone, else a blocked result naming the firewall error. `other` when the last start failed for another reason.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} log
 * @returns {Promise<HostFixes | HostBlocked | { kind: 'other' } | Extract<ModuleFix, { kind: 'restart_required' }>>}
 */
export async function firewallFailure(ctx, log) {
  const fatal = log.split('\n').findLast(line => line.includes(DAEMON_FATAL))?.trim()
  if (fatal === undefined || !FIREWALL_ERRORS.some(text => fatal.includes(text))) return { kind: 'other' }
  const { reasons, steps, missing } = await firewallToolNeed(ctx)
  if (missing.length > 0) return installByHand(ctx, missing, reasons, steps)
  if (steps.length > 0) return { kind: 'fixes', reasons, steps }
  const module = await firewallModule(ctx)
  const fix = await firewallModuleFix(ctx, module)
  if (fix.kind === 'restart_required' || fix.kind === 'blocked') return fix
  if (fix.kind === 'step') {
    const reason = `Docker could not set up its firewall and the kernel module ${module} is not loaded`
    return { kind: 'fixes', reasons: [reason], steps: [fix.step] }
  }
  return {
    kind: 'blocked',
    reason: "Kovo's rootless Docker did not start because it could not set up the firewall that keeps lab networks isolated. " +
      `A firewall tool is installed, so installing packages will not fix it, and Kovo's root script has no fix for this error: ${fatal}`,
    remediation: userThenSetup('Show the user this firewall error: the firewall of this computer has to work first'),
    reasons: [],
    steps: [],
  }
}

/** @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} module */
const firewallModuleFix = (ctx, module) =>
  moduleFix(ctx, module, `loads firewall module ${module} at every start, to keep lab networks isolated`)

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
 * more, and only a restart helps. When the computer started after the last change of {@link MODULES_DIR}, that restart happened, and
 * it started the old kernel again.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} name
 * @param {string} change the plain words the user reads (one short line) @returns {Promise<ModuleFix>}
 */
async function moduleFix(ctx, name, change) {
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
 * How packages get into /usr here, from the mount that has it (`/usr` or `/`; the last one mounted there counts). The file
 * /run/ostree-booted is how libostree itself knows that it runs the system (`OSTREE_PATH_BOOTED`,
 * https://github.com/ostreedev/ostree/blob/main/src/libostree/ostree-sysroot.c).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<SystemFiles>}
 */
async function systemFiles(ctx) {
  // proc_pid_mountinfo(5): `id parent major:minor root mountpoint options [fields] - type source super-options`
  const mounts = ((await readOrNull(ctx, '/proc/self/mountinfo')) ?? '').split('\n').map(line => line.split(' '))
  const mount = mounts.findLast(fields => fields[4] === '/usr') ?? mounts.findLast(fields => fields[4] === '/')
  const readOnly = [mount?.[5], mount?.at(-1)].some(options => options?.split(',').includes('ro'))
  if (!readOnly) return 'writable'
  return (await exists(ctx, '/run/ostree-booted')) && (await hasCommand(ctx, 'rpm-ostree')) ? 'ostree' : 'read_only'
}

/**
 * The distro's own package manager that can install here; null when Kovo knows none of the installed ones. os-release
 * decides first, because any distro can carry another's manager as an extra package. Its `ID` comes before the `ID_LIKE` families.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<PackageManager | null>}
 */
async function packageManager(ctx) {
  const files = await systemFiles(ctx)
  const installed = []
  for (const manager of PACKAGE_MANAGERS) if (manager.installsOn === files && (await hasCommand(ctx, manager.name))) installed.push(manager)
  for (const id of await distroIds(ctx)) {
    const own = installed.find(manager => manager.distros.includes(id))
    if (own !== undefined) return own
  }
  return installed[0] ?? null
}

/**
 * Install the package providing `tool` with this host's package manager; null when Kovo does not know that. The script itself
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
    change: change(/** @type {string} */ (shortName(pkg)), manager.name),
    undo: removeStep(root, manager, pkg),
    lines: [
      `kovo_had=yes; ${manager.installed(pkg)} || kovo_had=no`,
      `kovo_record() { if [ "$kovo_had" = no ] && ${manager.installed(pkg)}; then ${record} || :; fi; }`,
      `echo ${shQuote(WAITS_FOR_UPDATES)}`,
      ...manager.install(pkg),
      'kovo_record',
    ],
    ledger,
  }
}

/** @param {Awaited<ReturnType<typeof rootRunner>>} root @param {PackageManager} manager @param {string} pkg */
const removeStep = (root, manager, pkg) =>
  `run \`${root.command(manager.remove(pkg))}\` if nothing else needs it${manager.installsOn === 'ostree' ? ', then restart' : ''}`

/** "(1) a; (2) b" @param {string[]} items */
const numbered = items => items.map((item, i) => `(${i + 1}) ${item}`).join('; ')

/**
 * Write the one root-fix script. `about` and `script.changes` come from the same steps as the script, so they always say
 * what it does. The same script still on disk means it was offered before and the need is still there
 * ({@link dropOfferedScript} removes it once the sandbox works).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
async function writeRootScript(ctx, reasons, steps) {
  const p = linuxPaths(ctx.homedir)
  const text = ['#!/bin/sh', '# One-time root setup so Kovo can run its sandbox without sudo.', 'set -eu',
    ...steps.flatMap(step => [`# ${step.change}`, ...step.lines]), `echo ${shQuote(SCRIPT_DONE)}`, ''].join('\n')
  const again = (await readOrNull(ctx, p.enableScript)) === text ? ' If the script printed an error, show it to your agent.' : ''
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.enableScript, text, { mode: 0o700 })
  // Made here, so it stays the user's file when the root script appends to it.
  if (steps.some(step => step.ledger !== undefined) && !(await exists(ctx, p.rootLedger))) await ctx.fs.writeFile(p.rootLedger, '')
  ctx.log(`linux runtime: wrote ${p.enableScript} (${reasons.join('; ')})`)
  const root = await rootRunner(ctx)
  return {
    root,
    command: root.command(`sh ${shQuote(p.enableScript)}`),
    about: `${reasons.join('; ')}. The script makes only the changes Kovo's sandbox needs: ${numbered(steps.map(s => s.change))}. ` +
      `To undo them later: ${numbered(steps.map(s => s.undo))}.${again}`,
    script: { changes: steps.map(({ change, undo }) => ({ change, undo })) },
  }
}

/**
 * Write the root-fix script and hand it to the human ({@link rootRunner}).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
export async function needsHuman(ctx, reasons, steps) {
  const user = (await identity(ctx)).user
  const { root, command, about, script } = await writeRootScript(ctx, reasons, steps)
  const kvm = await kvmGroupRoute(ctx, user)
  await recordKvmGroupAsk(ctx, user)
  return {
    kind: 'needs_human',
    reason: `The sandbox needs a one-time system change: ${about}`,
    script,
    action: `Run \`${command}\` (${root.how}) to allow Kovo's sandbox, then run \`${RESUME_COMMAND}\`.`,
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
 * The script deletes itself at its end; `set -e` ends it before that when a change could not be removed.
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
  for (const file of ROOT_MODULES.map(moduleFile)) {
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`rm -f ${file}`)
  }
  if (await exists(ctx, DELEGATE_FILE)) {
    leftovers.push(DELEGATE_FILE)
    lines.push(`rm -f ${DELEGATE_FILE}`, 'systemctl daemon-reload || true')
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
  const script = ['#!/bin/sh', '# Remove the system changes Kovo\'s one-time root setup made.', 'set -eu', ...lines,
    `rm -f ${shQuote(p.uninstallRootScript)}`, `echo ${shQuote(UNDO_DONE)}`, ''].join('\n')
  await ctx.fs.writeFile(p.uninstallRootScript, script, { mode: 0o700 })
  const command = root.command(`sh ${shQuote(p.uninstallRootScript)}`)
  return { kind: 'needs_root', script: p.uninstallRootScript, command, how: root.how, leftovers, packages }
}
