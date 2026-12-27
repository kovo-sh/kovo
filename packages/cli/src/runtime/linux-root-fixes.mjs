// One-time root fixes for the Linux rootless runtime: the single root script (uidmap, nftables, subordinate ids, userns
// sysctls, the rootlesskit and scoped Chromium AppArmor profiles) Kovo hands to the human, its package ledger, and the root
// uninstall script for those leftovers. Kovo never runs sudo itself.
import {
  APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_NAME, CHROMIUM_PROFILE_PATH, chromiumProfileLines, profileLines,
} from './chromium-userns.mjs'
import {
  APPARMOR_PROFILE_NAME, exists, hasCommand, identity, linuxPaths, readOrNull, RESUME_COMMAND, run, shQuote, systemPath,
} from './linux-host.mjs'
import { kvmGroupRoute } from './linux-session.mjs'

/**
 * @typedef {import('./linux.mjs').RootFollowUp} RootFollowUp
 * @typedef {{ change: string, undo: string, lines: string[] }} RootStep one change of the root script: its shell `lines`
 *   with the plain words the user reads before running them, and how to undo it (each a short phrase)
 */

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
 * none) plus human reasons, or a blocked result when no fix is known (no apt-get/dnf to install newuidmap or nft).
 */
export async function hostFixes(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const reasons = []
  /** @type {RootStep[]} */
  const steps = []
  if (!(await hasCommand(ctx, 'newuidmap')) || !(await hasCommand(ctx, 'newgidmap'))) {
    reasons.push('newuidmap/newgidmap are missing')
    const step = await packageStep(ctx, { 'apt-get': 'uidmap', dnf: 'shadow-utils' },
      (pkg, manager) => `installs the system package ${pkg} (newuidmap, newgidmap) with ${manager}`)
    if (step !== null) steps.push(step)
    else {
      return {
        kind: 'blocked',
        reason: 'newuidmap/newgidmap are missing and Kovo does not know this distro\'s package manager.',
        remediation: [
          { title: 'Install the package providing newuidmap (uidmap or shadow-utils), then re-run setup', command: RESUME_COMMAND },
        ],
      }
    }
  }
  const firewall = await firewallToolFix(ctx)
  if (firewall.kind === 'blocked') return firewall
  reasons.push(...firewall.reasons)
  steps.push(...firewall.steps)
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
  const step = await packageStep(ctx, { 'apt-get': 'nftables', dnf: 'nftables' },
    (pkg, manager) => `installs ${pkg} with ${manager}: lets Kovo's sandbox keep lab networks isolated`)
  if (step !== null) return { kind: 'fixes', reasons: [missing], steps: [step] }
  return {
    kind: 'blocked',
    reason: `This computer has a problem Kovo cannot fix itself: ${missing}. Kovo does not know this distro's package manager.`,
    remediation: [{ title: 'Install the package providing nft (usually nftables), then re-run setup', command: RESUME_COMMAND }],
  }
}

/**
 * Why dockerd's log says it stopped, when that is its firewall: the root step that fixes it (a missing tool, or a
 * kernel module that is not loaded, the same two checks as Docker's rootless setup tool), else a blocked result naming
 * the firewall error. `other` when the last start failed for another reason.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} log
 */
export async function firewallFailure(ctx, log) {
  const fatal = log.split('\n').findLast(line => line.includes(DAEMON_FATAL))?.trim()
  if (fatal === undefined || !FIREWALL_ERRORS.some(text => fatal.includes(text))) return { kind: 'other' }
  const tool = await firewallToolFix(ctx)
  if (tool.kind === 'blocked' || tool.steps.length > 0) return tool
  const module = await firewallModule(ctx)
  if (!(await moduleAvailable(ctx, module)) && !(await exists(ctx, moduleFile(module)))) {
    const file = moduleFile(module)
    /** @type {RootStep} */
    const step = {
      change: `loads firewall module ${module} at every start, to keep lab networks isolated`,
      undo: `delete ${file}, then restart`,
      lines: [`modprobe ${module}`, `echo ${module} > ${file}`],
    }
    return { kind: 'fixes', reasons: [`Docker could not set up its firewall and the kernel module ${module} is not loaded`], steps: [step] }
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

/** Is the kernel module loaded, or built into the running kernel? */
async function moduleAvailable(ctx, name) {
  if ((await readOrNull(ctx, '/proc/modules'))?.split('\n').some(line => line.split(' ')[0] === name)) return true
  const release = (await run(ctx, 'uname', ['-r'])).stdout.trim()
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
 * Install one package with this host's package manager; null when Kovo does not know it.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {{ 'apt-get': string, dnf: string }} packages
 * @param {(pkg: string, manager: string) => string} change the plain words the user reads (at most 80 characters)
 * @returns {Promise<RootStep | null>}
 */
async function packageStep(ctx, packages, change) {
  const manager = (await hasCommand(ctx, 'apt-get')) ? 'apt-get' : (await hasCommand(ctx, 'dnf')) ? 'dnf' : null
  if (manager === null) return null
  const pkg = packages[manager]
  return {
    change: change(pkg, manager),
    undo: `run \`sudo ${manager} remove ${pkg}\` if nothing else needs it`,
    lines: manager === 'apt-get' ? guardedAptInstall(pkg) : [`dnf install -y ${pkg}`],
  }
}

/**
 * The install line stays verbatim (`apt-get install -y <pkg>`) so recordRootPackages still ledgers it; `apt-get update`
 * refreshes stale lists first, and an EXIT trap armed around both prints a plain hint naming the package
 * when `set -e` aborts.
 */
function guardedAptInstall(pkg) {
  const hint = `Kovo: could not install package ${pkg}. Check the apt sources (/etc/apt/sources.list*), then re-run this script.`
  const trap = `trap 'rc=$?; [ "$rc" -eq 0 ] || echo "${hint}" >&2' EXIT`
  return [trap, 'apt-get update', `apt-get install -y ${pkg}`, 'trap - EXIT']
}

/** "(1) a; (2) b" @param {string[]} items */
const numbered = items => items.map((item, i) => `(${i + 1}) ${item}`).join('; ')

/**
 * Write the one root-fix script and hand it to the human: pkexec (GUI dialog) on a desktop, else sudo. The message and
 * `script.changes` come from the same steps as the script, so they always say what it does.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string[]} reasons @param {RootStep[]} steps
 */
export async function needsHuman(ctx, reasons, steps) {
  const user = (await identity(ctx)).user
  const p = linuxPaths(ctx.homedir)
  const script = ['#!/bin/sh', '# One-time root setup so Kovo can run its sandbox without sudo.', 'set -eu',
    ...steps.flatMap(step => [`# ${step.change}`, ...step.lines]), ''].join('\n')
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.enableScript, script, { mode: 0o700 })
  await recordRootPackages(ctx, steps.flatMap(step => step.lines))
  ctx.log(`linux runtime: wrote ${p.enableScript} (${reasons.join('; ')})`)
  const desktop = Boolean(ctx.env.DISPLAY?.trim() || ctx.env.WAYLAND_DISPLAY?.trim())
  const viaPkexec = desktop && (await hasCommand(ctx, 'pkexec'))
  const command = `${viaPkexec ? 'pkexec' : 'sudo'} sh ${shQuote(p.enableScript)}`
  const how = viaPkexec ? 'one password dialog' : 'in a terminal, as a user who can use sudo'
  const fix = `Run \`${command}\` (${how}) to allow Kovo's sandbox, then run \`${RESUME_COMMAND}\`.`
  const kvm = await kvmGroupRoute(ctx, user)
  return {
    kind: 'needs_human',
    reason:
      `The sandbox needs a one-time system change: ${reasons.join('; ')}. The script makes only the changes ` +
      `Kovo's sandbox needs: ${numbered(steps.map(s => s.change))}. To undo them later: ${numbered(steps.map(s => s.undo))}.`,
    script: { changes: steps.map(({ change, undo }) => ({ change, undo })) },
    action: fix,
    resumeCommand: RESUME_COMMAND,
    // Its command works only after an admin step and a new login, so it never leads.
    later: kvm.kind === 'kvm_group'
      ? [{ title: `Instead of the script, only after an admin step and a new login: ${kvm.title}`, command: kvm.command }]
      : [],
  }
}

/** Remember which packages Kovo's script installs, so uninstall can name them (never removes them silently). */
async function recordRootPackages(ctx, lines) {
  const p = linuxPaths(ctx.homedir)
  const packages = new Set(await recordedPackages(ctx))
  for (const line of lines) {
    const install = /^(apt-get|dnf) install -y (\S+)$/.exec(line)
    if (install) packages.add(`${install[1]}:${install[2]}`)
  }
  await ctx.fs.writeFile(p.rootLedger, `${JSON.stringify({ packages: [...packages] })}\n`)
}

/** @returns {Promise<string[]>} `<manager>:<package>` entries Kovo's root script installs. */
async function recordedPackages(ctx) {
  const text = await readOrNull(ctx, linuxPaths(ctx.homedir).rootLedger)
  if (text === null) return []
  const parsed = JSON.parse(text)
  return Array.isArray(parsed?.packages) ? parsed.packages.filter(x => typeof x === 'string') : []
}

/**
 * Root-owned leftovers from Kovo's enable-sandbox.sh, as one script outside `~/.kovo`. Packages are listed but left
 * commented out: other software may depend on them.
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
  for (const entry of await recordedPackages(ctx)) {
    const [manager, pkg] = entry.split(':')
    leftovers.push(`package ${pkg} (installed by Kovo's enable-sandbox.sh; kept)`)
    lines.push(`# ${manager === 'apt-get' ? 'apt-get remove -y' : 'dnf remove -y'} ${pkg}  # uncomment if nothing else needs it`)
  }
  if (leftovers.length === 0) {
    await ctx.fs.rm(p.uninstallRootScript, { recursive: true, force: true })
    return { kind: 'none' }
  }
  const script = ['#!/bin/sh', '# Remove the system changes Kovo\'s one-time root setup made.', 'set -eu', ...lines, ''].join('\n')
  await ctx.fs.writeFile(p.uninstallRootScript, script, { mode: 0o700 })
  return { kind: 'needs_root', script: p.uninstallRootScript, command: `sudo sh ${shQuote(p.uninstallRootScript)}`, leftovers }
}
