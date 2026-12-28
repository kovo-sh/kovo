// The packages of the Linux root script: the distro's own package manager, the step that installs a missing tool with it, and
// the ledger of what that script added. Kovo never runs these commands itself.
import {
  distroIds, exists, hasCommand, linuxPaths, readOrNull, RESUME_COMMAND, rootRunner, run, shQuote,
} from './linux-host.mjs'

/**
 * @typedef {import('./linux-root-results.mjs').RootStep} RootStep
 * @typedef {'newuidmap' | 'nft' | 'userBus'} RootTool what the root script can install: a missing program, or the systemd
 *   user units of the D-Bus session bus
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
const WAITS_FOR_UPDATES =
  'Kovo: waiting for this computer to finish its own updates, if it is installing any. This can take several minutes.'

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
export const TOOLS = Object.freeze({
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
export const usualPackages = tool =>
  [...new Set(PACKAGE_MANAGERS.map(manager => shortName(manager.packages[tool])))].join(', ')

/**
 * `commands` with an EXIT trap armed around them that prints a plain hint (no quotes in it) when `set -e` aborts, and still
 * records a package that was installed all the same ({@link packageStep} defines `kovo_record`).
 */
function hinted(commands, hint) {
  return [`trap 'rc=$?; [ "$rc" -eq 0 ] || echo "${hint}" >&2; kovo_record' EXIT`, ...commands.split('\n'), 'trap - EXIT']
}

/** @type {ToolNeed} */
export const NO_NEED = Object.freeze({ reasons: [], steps: [], missing: [] })

/** What a missing `tool` needs: the root step that installs it, or an administrator. @returns {Promise<ToolNeed>} */
export async function toolNeed(ctx, tool) {
  const step = await packageStep(ctx, tool, TOOLS[tool].change)
  return step === null ? { ...NO_NEED, missing: [tool] } : { reasons: [TOOLS[tool].missing], steps: [step], missing: [] }
}

/**
 * How packages get into /usr here, from the mount that has it (`/usr` or `/`; the last one mounted there counts). The file
 * /run/ostree-booted is how libostree itself knows that it runs the system (`OSTREE_PATH_BOOTED`,
 * https://github.com/ostreedev/ostree/blob/main/src/libostree/ostree-sysroot.c).
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<SystemFiles>}
 */
export async function systemFiles(ctx) {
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
export const removeStep = (root, manager, pkg) =>
  `run \`${root.command(manager.remove(pkg))}\` if nothing else needs it${manager.installsOn === 'ostree' ? ', then restart' : ''}`

/**
 * The packages Kovo's root script added that are still installed.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<{ manager: PackageManager, pkg: string }[]>}
 */
export async function addedPackages(ctx) {
  const added = []
  for (const entry of new Set((await readOrNull(ctx, linuxPaths(ctx.homedir).rootLedger))?.split('\n'))) {
    const [name, pkg] = entry.split(':')
    const manager = PACKAGE_MANAGERS.find(known => known.name === name)
    if (manager === undefined || !Object.values(manager.packages).includes(pkg)) continue
    if ((await run(ctx, 'sh', ['-c', manager.installed(pkg)])).code === 0) added.push({ manager, pkg })
  }
  return added
}
