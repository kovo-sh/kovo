// One-time root fixes for the Linux rootless runtime: the single root script (uidmap, subordinate ids, userns sysctls,
// the rootlesskit and scoped Chromium AppArmor profiles) Kovo hands to the human, its package ledger, and the root
// uninstall script for those leftovers. Kovo never runs sudo itself.
import {
  APPARMOR_RESTRICT_SYSCTL, CHROMIUM_PROFILE_NAME, CHROMIUM_PROFILE_PATH, chromiumProfileLines, profileLines,
} from './chromium-userns.mjs'
import {
  APPARMOR_PROFILE_NAME, exists, hasCommand, identity, linuxPaths, readOrNull, RESUME_COMMAND, shQuote,
} from './linux-host.mjs'
import { kvmGroupRoute } from './linux-session.mjs'

/** @typedef {import('./linux.mjs').RootFollowUp} RootFollowUp */

const SYSCTL_FIXES = Object.freeze([
  ['/proc/sys/kernel/unprivileged_userns_clone', 'kernel.unprivileged_userns_clone', '1'],
  ['/proc/sys/user/max_user_namespaces', 'user.max_user_namespaces', '28633'],
])
const SUBID_COUNT = 65_536
const SUBID_FLOOR = 100_000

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
 * Host prerequisites rootless Docker needs and only root can fix. Returns the root-fix script lines (empty when
 * none) plus human reasons, or a blocked result when no fix is known (no apt-get/dnf to install newuidmap).
 */
export async function hostFixes(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const reasons = []
  const lines = []
  if (!(await hasCommand(ctx, 'newuidmap')) || !(await hasCommand(ctx, 'newgidmap'))) {
    reasons.push('newuidmap/newgidmap are missing')
    if (await hasCommand(ctx, 'apt-get')) lines.push(...guardedAptInstall('uidmap'))
    else if (await hasCommand(ctx, 'dnf')) lines.push('dnf install -y shadow-utils')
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
  const [subuid, subgid] = await Promise.all([readOrNull(ctx, '/etc/subuid'), readOrNull(ctx, '/etc/subgid')])
  const subuidOk = hasSubidEntry(subuid, ident.user, ident.uid)
  const subgidOk = hasSubidEntry(subgid, ident.user, ident.uid)
  if (!subuidOk || !subgidOk) {
    reasons.push(`user ${ident.user} has no subordinate id range`)
    const start = nextSubidStart(subuid, subgid)
    const entry = shQuote(`${ident.user}:${start}:${SUBID_COUNT}`)
    if (!subuidOk) lines.push(`echo ${entry} >> /etc/subuid`)
    if (!subgidOk) lines.push(`echo ${entry} >> /etc/subgid`)
  }
  for (const [path, key, value] of SYSCTL_FIXES) {
    if ((await readOrNull(ctx, path))?.trim() !== '0') continue
    reasons.push(`${key} is 0`)
    lines.push(`echo ${key}=${value} > /etc/sysctl.d/99-kovo-${key.replaceAll('.', '-')}.conf`, `sysctl -w ${key}=${value}`)
  }
  if ((await apparmorRestricted(ctx)) && !(await exists(ctx, `/etc/apparmor.d/${APPARMOR_PROFILE_NAME}`))) {
    reasons.push('AppArmor blocks unprivileged user namespaces')
    lines.push(...apparmorLines(p.rootlesskit))
  }
  const chromium = await chromiumFix(ctx)
  return { kind: 'fixes', reasons: [...reasons, ...chromium.reasons], lines: [...lines, ...chromium.lines] }
}

async function apparmorRestricted(ctx) {
  return (await readOrNull(ctx, APPARMOR_RESTRICT_SYSCTL))?.trim() === '1'
}

/**
 * The Chromium sandbox inside the kovo container needs userns, which `kernel.apparmor_restrict_unprivileged_userns=1`
 * denies on every engine (system or rootless Docker). The fix is the scoped profile, never the global sysctl.
 * @returns {Promise<{ kind: 'fixes', reasons: string[], lines: string[] }>}
 */
export async function chromiumFix(ctx) {
  if (!(await apparmorRestricted(ctx)) || (await exists(ctx, CHROMIUM_PROFILE_PATH))) {
    return { kind: 'fixes', reasons: [], lines: [] }
  }
  return { kind: 'fixes', reasons: ['AppArmor blocks the Chromium sandbox (browser sign-in)'], lines: chromiumProfileLines() }
}

export function apparmorLines(rootlesskitPath) {
  return profileLines(APPARMOR_PROFILE_NAME, apparmorProfile(rootlesskitPath))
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

/** Write the one root-fix script and hand it to the human: pkexec (GUI dialog) on a desktop, else sudo. */
export async function needsHuman(ctx, reasons, lines) {
  const user = (await identity(ctx)).user
  const p = linuxPaths(ctx.homedir)
  const script = ['#!/bin/sh', '# One-time root setup so Kovo can run its sandbox without sudo.', 'set -eu', ...lines, ''].join('\n')
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.enableScript, script, { mode: 0o700 })
  await recordRootPackages(ctx, lines)
  ctx.log(`linux runtime: wrote ${p.enableScript} (${reasons.join('; ')})`)
  const desktop = Boolean(ctx.env.DISPLAY?.trim() || ctx.env.WAYLAND_DISPLAY?.trim())
  const viaPkexec = desktop && (await hasCommand(ctx, 'pkexec'))
  const command = `${viaPkexec ? 'pkexec' : 'sudo'} sh ${shQuote(p.enableScript)}`
  const how = viaPkexec ? 'one password dialog' : 'in a terminal, as a user who can use sudo'
  const fix = `Run \`${command}\` (${how}) to allow Kovo's sandbox, then run \`${RESUME_COMMAND}\`.`
  const kvm = await kvmGroupRoute(ctx, user)
  return {
    kind: 'needs_human',
    reason: `The sandbox needs a one-time system change: ${reasons.join('; ')}.`,
    action: kvm.kind === 'kvm_group' ? `Quickest: ${kvm.title.replace(/^./, c => c.toLowerCase())} (\`${kvm.command}\`). Or: ${fix}` : fix,
    // The command matches the route the action leads with.
    resumeCommand: kvm.kind === 'kvm_group' ? kvm.command : RESUME_COMMAND,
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
    const file = `/etc/apparmor.d/${name}`
    if (!(await exists(ctx, file))) continue
    leftovers.push(file)
    lines.push(`apparmor_parser -R ${file} || true`, `rm -f ${file}`)
  }
  for (const [, key] of SYSCTL_FIXES) {
    const file = `/etc/sysctl.d/99-kovo-${key.replaceAll('.', '-')}.conf`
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
