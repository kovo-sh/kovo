// One-time root fixes for the Linux rootless runtime: what this computer needs (uidmap, nftables, the user bus, subordinate
// ids, userns sysctls, container limits for the user's session, the rootlesskit and scoped Chromium AppArmor profiles), and
// what only the user or an administrator can do. Kovo never runs sudo itself.
// The shapes of these answers are in `linux-root-results.mjs`, the packages in `linux-root-packages.mjs`, kernel modules,
// firewall and AppArmor in `linux-root-kernel.mjs`, and the root script and its uninstall script in `linux-root-script.mjs`.
import { cannotScan, limitNames } from '../container-limits.mjs'
import { canMap, idNamespace } from './linux-container.mjs'
import { DELEGATE_FILE, delegateFiles } from './linux-delegate.mjs'
import {
  APPARMOR_PROFILE_NAME, exists, hasCommand, identity, linuxPaths, readOrNull, RESUME_COMMAND, runtimeDir, shQuote,
} from './linux-host.mjs'
import { kvmAccess, probeKvm } from './linux-kvm.mjs'
import { startedSinceChange } from './linux-restart.mjs'
import {
  apparmorRestricted, chromiumFix, firewallModule, firewallModuleFix, firewallTool, moduleFix, profileFile, rootlesskitStep,
  SYSCTL_FIXES, sysctlFile, TUN_MODULE,
} from './linux-root-kernel.mjs'
import { NO_NEED, systemFiles, toolNeed, TOOLS, usualPackages } from './linux-root-packages.mjs'
import { onlyUserCan, userThenSetup } from './linux-root-results.mjs'
import { numbered, writeRootScript } from './linux-root-script.mjs'
import {
  engineCgroups, engineLimits, limitDelegation, sessionRuns, USER_BUS_HINT, userBus,
} from './linux-session.mjs'
import { DOCKER_GROUP_POWER, installedDockerGap, joinDockerGroup } from './linux-system-docker.mjs'
import { insideWsl2 } from './wsl-guest.mjs'

export { apparmorProfile, chromiumFix, firewallTool, rootlesskitStep } from './linux-root-kernel.mjs'
export { userThenSetup } from './linux-root-results.mjs'
export { keptPackages } from './linux-root-packages.mjs'
export { dropOfferedScript, needsHuman, writeRootUninstall } from './linux-root-script.mjs'

/**
 * @typedef {import('./linux-root-results.mjs').RootStep} RootStep
 * @typedef {import('./linux-root-results.mjs').HostFixes} HostFixes
 * @typedef {import('./linux-root-results.mjs').HostBlocked} HostBlocked
 * @typedef {import('./linux-root-kernel.mjs').ModuleFix} ModuleFix
 * @typedef {import('./linux-root-packages.mjs').RootTool} RootTool
 * @typedef {import('./linux-root-packages.mjs').ToolNeed} ToolNeed
 */

/** What dockerd's fatal line says when its firewall setup failed (moby v29 libnetwork: firewall_linux, nft_exec, iptables). */
const DAEMON_FATAL = 'failed to start daemon'
const FIREWALL_ERRORS = Object.freeze([
  'firewall-backend is set to nftables:', 'running nft:', 'iptables not found', 'iptables failed:',
])
/** Through this device the sandbox gets its network. */
const TUN_DEVICE = '/dev/net/tun'
/** Exists only while systemd runs the computer: sd_booted(3) looks at the same folder. */
const SYSTEMD_RUNS = '/run/systemd/system'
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

/**
 * Host prerequisites rootless Docker needs and only root can fix: everything that is missing, in one result. Returns the
 * root-fix script steps (empty when none) plus human reasons, or a blocked result when an administrator has to install
 * programs by hand (no known package manager, or a read-only system), only a restart is left (`nextStart`) or no step made
 * here can help (inside a container, or without systemd).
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
  const waiting = needs.flatMap(need => need.waiting)
  const subuidOk = hasSubidEntry(subuid, ident.user, ident.uid)
  const subgidOk = hasSubidEntry(subgid, ident.user, ident.uid)
  if (!subuidOk || !subgidOk) {
    reasons.push(`user ${ident.user} has no subordinate id range`)
    const entry = `${ident.user}:${start}:${SUBID_COUNT}`
    const range = (what, file) => ({
      change: `adds a ${what} range (${SUBID_COUNT} ids) for your user ${ident.user} to ${file}`,
      undo: `delete the line ${entry} from ${file}`,
      // Asked first: with the same range twice, newuidmap refuses to start the sandbox, and a script can run twice.
      lines: [`if ! grep -qxF ${shQuote(entry)} ${file} 2>/dev/null; then`, `echo ${shQuote(entry)} >> ${file}`, 'fi'],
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
  // Last: what the script can still do comes first, so that one restart is enough.
  if (steps.length === 0 && waiting.length > 0) return nextStart(waiting)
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
  if (bus.waiting.length > 0) return nextStart(bus.waiting)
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
  const restart = readOnly ? '. Restart the computer after that: such a system usually has a new program only from its next start on' : ''
  return {
    kind: 'blocked',
    reason: `This computer has a problem Kovo cannot fix itself: ${missing.map(tool => TOOLS[tool].missing).join('; ')}. ` +
      `${why} an administrator of this computer has to install: ${programs}.`,
    remediation: userThenSetup(`Ask an administrator of this computer to install these ${how}: ${programs}${restart}`),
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
  const { line, about, script } = await writeRootScript(ctx, reasons, steps)
  const run = `Then run \`${line.command}\` (${line.how}) to allow Kovo's sandbox`
  return {
    kind: 'blocked',
    reason: `${reason} The sandbox also needs a one-time system change: ${about}`,
    remediation: [byHand, { title: `${run}${line.note && `.${line.note}`}`, command: null }, ...after],
    script,
  }
}

/**
 * Every program is installed, but these packages only in the next version of the system.
 * @param {string[]} packages @returns {HostBlocked}
 */
const nextStart = packages => onlyUserCan(
  `What Kovo's sandbox needs is installed (${packages.join(' and ')}), but only in the next version of this system, which starts with ` +
    'the next restart of the computer.',
  'Restart the computer',
)

/** What a host with no firewall tool (minimal RHEL-family images) needs. @returns {Promise<ToolNeed>} */
const firewallToolNeed = async ctx => ((await firewallTool(ctx)) === null ? toolNeed(ctx, 'nft') : NO_NEED)

/** The user bus, when the systemd user manager will run the engine but has no unit for that bus. @returns {Promise<ToolNeed>} */
const userBusNeed = async (ctx, uid) =>
  ((await userBus(ctx, await runtimeDir(ctx, uid))).kind === 'not_installed' ? toolNeed(ctx, 'userBus') : NO_NEED)

/**
 * The root step installing the user bus, when it is missing (stock Debian server images). No steps when Kovo knows no
 * package for it: the engine then starts without container limits, and {@link limitsGap} says so. Blocked when it is installed
 * and only a restart is left.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} uid @returns {Promise<HostFixes | HostBlocked>}
 */
export async function userBusFix(ctx, uid) {
  const { reasons, steps, waiting } = await userBusNeed(ctx, uid)
  if (waiting.length > 0) return nextStart(waiting)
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
  const { reasons, steps, missing, waiting } = await firewallToolNeed(ctx)
  if (waiting.length > 0) return nextStart(waiting)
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
