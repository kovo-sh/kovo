// Linux sessions without a desktop seat (`su - <user>`, `sudo -u`, cron, some CI containers): no systemd user manager,
// no `/run/user/<uid>` and no user slice. Rootless dockerd's systemd cgroup driver needs both the user slice and the
// user bus, so without them every container start fails. Lingering gives the user a manager without a login; a
// dockerd that still has neither uses the cgroupfs driver. A minimal image can have the manager but no bus: Debian ships
// the bus's user units in a package of its own, `dbus-user-session`. Effects go through the injected `ctx`.
import { join } from 'node:path'
import { LIMIT_CONTROLLERS, LIMITS_TEMPLATE, readLimits } from '../container-limits.mjs'
import { idNamespace } from './linux-container.mjs'
import { exists, readOrNull, run } from './linux-host.mjs'
import { kvmAccess, kvmGroupSteps } from './linux-kvm.mjs'

/** The user manager appears within seconds of `loginctl enable-linger`. */
const USER_MANAGER_POLLS = 10
const USER_MANAGER_POLL_MS = 500
/** dockerd stops its containers on SIGTERM before it exits. */
const STOP_POLLS = 30
const STOP_POLL_MS = 1_000
const CGROUPFS_ARGS = Object.freeze(['--exec-opt', 'native.cgroupdriver=cgroupfs'])

/** @param {string} uid */
const userSlice = uid => `/sys/fs/cgroup/user.slice/user-${uid}.slice`

/**
 * Wait for the user manager a just-enabled linger starts (its slice and `/run/user/<uid>`).
 * @param {{ fs: { access(path: string): Promise<void> }, sleep(ms: number): Promise<void> }} ctx
 * @param {string} uid
 * @returns {Promise<boolean>}
 */
export async function waitForUserManager(ctx, uid) {
  for (let i = 0; i < USER_MANAGER_POLLS; i++) {
    if ((await exists(ctx, userSlice(uid))) && (await exists(ctx, `/run/user/${uid}`))) return true
    await ctx.sleep(USER_MANAGER_POLL_MS)
  }
  return false
}

/** The systemd user unit that opens the user bus, and the plain words for the package that has it. */
const BUS_UNIT = 'dbus.socket'
export const USER_BUS_PACKAGE = `the package with the systemd user unit ${BUS_UNIT} (dbus-user-session on Debian and Ubuntu)`
export const NO_USER_BUS =
  "Docker cannot start any container: it limits each container's memory and CPU through this user's D-Bus session bus, and it " +
  'cannot use that bus.'
export const USER_BUS_HINT = `Run \`systemctl --user start ${BUS_UNIT}\`. If that fails, have an administrator of this computer install ` +
  `${USER_BUS_PACKAGE}, then run \`kovo setup --json\`.`

/**
 * Does a bus answer on the socket `<dir>/bus`? Systemd leaves the socket file behind when the user bus stops, so the file
 * alone says nothing. busctl ships with systemd, which the systemd cgroup driver needs anyway.
 * @param {Pick<import('./linux.mjs').RuntimeCtx, 'exec' | 'env'> & { fs: { access(path: string): Promise<void> } }} ctx
 * @param {string} dir @returns {Promise<boolean>}
 */
export async function userBusAnswers(ctx, dir) {
  const bus = join(dir, 'bus')
  if (!(await exists(ctx, bus))) return false
  const address = `unix:path=${bus.split('/').map(encodeURIComponent).join('/')}`
  const name = 'org.freedesktop.DBus'
  return (await run(ctx, 'busctl', [`--address=${address}`, 'call', name, '/org/freedesktop/DBus', name, 'GetId'])).code === 0
}

/**
 * The user bus under runtime dir `xdg`, started first when systemd can: a user manager that is already running needs a
 * reload to see units a package just installed, then its bus socket starts without a new login or a reboot.
 * `not_installed`: this computer has no unit for it. `not_started`: it has one, so installing a package will not help.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @param {string} xdg
 * @returns {Promise<{ kind: 'running' } | { kind: 'no_manager' } | { kind: 'not_installed' } | { kind: 'not_started' }>}
 */
export async function userBus(ctx, xdg) {
  if (await userBusAnswers(ctx, xdg)) return { kind: 'running' }
  if ((await run(ctx, 'systemctl', ['--user', 'daemon-reload'])).code !== 0) return { kind: 'no_manager' }
  const unit = await run(ctx, 'systemctl', ['--user', 'show', BUS_UNIT, '--property=LoadState', '--value'])
  if (unit.stdout.trim() === 'not-found') return { kind: 'not_installed' }
  const start = await run(ctx, 'systemctl', ['--user', 'start', BUS_UNIT])
  if (await userBusAnswers(ctx, xdg)) return { kind: 'running' }
  ctx.log(`linux runtime: nothing answers on ${join(xdg, 'bus')} after starting ${BUS_UNIT} (exit ${start.code}): ${start.stderr.trim()}`)
  return { kind: 'not_started' }
}

/** Can an engine that starts now use this user's systemd session: its slice, and the user bus under its runtime dir? */
export const sessionRuns = async (ctx, uid, xdg) =>
  (await userBus(ctx, xdg)).kind === 'running' && (await exists(ctx, userSlice(uid)))

/**
 * Extra dockerd args, for the systemd user service and the background dockerd alike: cgroupfs unless the user slice AND
 * the user bus under the engine's runtime dir are there (the systemd driver creates container scopes through that bus, inside
 * that slice).
 * @param {import('./linux.mjs').RuntimeCtx} ctx
 * @param {string} uid @param {string} xdg
 * @returns {Promise<readonly string[]>}
 */
export async function cgroupDriverArgs(ctx, uid, xdg) {
  if (await sessionRuns(ctx, uid, xdg)) return []
  ctx.log(`linux runtime: no systemd user session (no ${userSlice(uid)}, or no bus on ${join(xdg, 'bus')}); dockerd uses cgroupfs`)
  return CGROUPFS_ARGS
}

/**
 * May this user's session limit containers? A rootless engine can only use the cgroup controllers systemd gives the user
 * manager, and many distros give it `memory` and `pids` but not `cpu`. Read from the cgroup files alone.
 * @param {Pick<import('./linux.mjs').RuntimeCtx, 'fs'>} ctx @param {string} uid
 * @returns {Promise<{ kind: 'delegated' } | { kind: 'not_delegated', missing: import('../container-limits.mjs').LimitController[] }
 *   | { kind: 'absent', missing: import('../container-limits.mjs').LimitController[] } | { kind: 'no_cgroup_v2' }
 *   | { kind: 'no_user_manager' }>} `absent`: this computer itself does not have them, so no setting can give them
 */
export async function limitDelegation(ctx, uid) {
  const missingFrom = text => LIMIT_CONTROLLERS.filter(name => !text.split(/\s+/).includes(name))
  const computer = await readOrNull(ctx, '/sys/fs/cgroup/cgroup.controllers')
  if (computer === null) return { kind: 'no_cgroup_v2' }
  const absent = missingFrom(computer)
  if (absent.length > 0) return { kind: 'absent', missing: absent }
  const session = await readOrNull(ctx, `${userSlice(uid)}/user@${uid}.service/cgroup.controllers`)
  if (session === null) return { kind: 'no_user_manager' }
  const missing = missingFrom(session)
  return missing.length === 0 ? { kind: 'delegated' } : { kind: 'not_delegated', missing }
}

/** `docker` args that make the engine report its cgroup driver, whether it is rootless, and its limits ({@link engineCgroups}). */
export const CGROUP_INFO_ARGS = Object.freeze(
  ['info', '--format', `{"driver":{{json .CgroupDriver}},"security":{{json .SecurityOptions}},"limits":${LIMITS_TEMPLATE}}`])

/** Which container limits the engine can apply. @param {{ code: number, stdout: string }} info the {@link CGROUP_INFO_ARGS} result */
export const engineLimits = info => readLimits(info.code === 0 ? cgroupFacts(info.stdout)?.limits : undefined)

/**
 * Can this engine apply its cgroup driver? Only a rootless engine depends on the user bus. Rootless dockerd reports the
 * driver `none` when it runs with cgroupfs: containers start, and Docker silently discards their limits.
 * @param {Parameters<typeof userBusAnswers>[0]} ctx
 * @param {{ code: number, stdout: string }} info the {@link CGROUP_INFO_ARGS} result
 * @param {readonly string[]} dirs runtime dirs whose `bus` the engine can use
 * @returns {Promise<{ kind: 'rootful' } | { kind: 'limited' } | { kind: 'no_limits', bus: boolean } | { kind: 'no_user_bus' }
 *   | { kind: 'unknown' }>} `bus`: the bus answers now, so the engine's next start can apply limits
 */
export async function engineCgroups(ctx, info, dirs) {
  const facts = info.code === 0 ? cgroupFacts(info.stdout) : null
  if (facts === null) return { kind: 'unknown' }
  if (!facts.security.some(option => String(option).split(',').includes('name=rootless'))) return { kind: 'rootful' }
  let bus = false
  for (const dir of new Set(dirs)) bus ||= await userBusAnswers(ctx, dir)
  if (facts.driver !== 'systemd') return { kind: 'no_limits', bus }
  return { kind: bus ? 'limited' : 'no_user_bus' }
}

/** @param {string} text @returns {{ driver: string, security: unknown[], limits?: unknown } | null} null when it is no such report */
function cgroupFacts(text) {
  let facts
  try {
    facts = JSON.parse(text)
  } catch {
    return null
  }
  return typeof facts?.driver === 'string' && Array.isArray(facts.security) ? facts : null
}

/**
 * Did a container start fail because runc could not create the container's systemd scope? Without the user bus it asks
 * the system manager, which refuses ("Interactive authentication required").
 * @param {string} text docker's output
 */
export const isUserBusFailure = text =>
  /(?:unable to start|error while starting) unit [^\n]*(?:Interactive authentication required|\/run\/systemd\/private)/.test(text)

/**
 * Stop a live background dockerd and wait for it to exit (SIGKILL after the grace period). Throws when it still runs after that.
 * @param {{ exec(cmd: string, args: string[], opts?: object): Promise<{ code: number, stderr: string }>,
 *   sleep(ms: number): Promise<void> }} ctx
 * @param {string} pid @param {() => Promise<boolean>} alive
 */
export async function stopDockerd(ctx, pid, alive) {
  const ends = async () => {
    for (let i = 0; i < STOP_POLLS; i++) {
      if (!(await alive())) return true
      await ctx.sleep(STOP_POLL_MS)
    }
    return false
  }
  await ctx.exec('kill', ['-TERM', pid], { timeoutMs: 10_000 })
  if (await ends()) return
  const kill = await ctx.exec('kill', ['-KILL', pid], { timeoutMs: 10_000 })
  // A process that waits for a disk ends only after that: a signal that was sent is not yet an end.
  if (kill.code === 0 ? await ends() : !(await alive())) return
  throw new Error(`dockerd (pid ${pid}) is still running${kill.code === 0 ? '' : `: ${kill.stderr.trim()}`}`)
}

/**
 * The kvm-group route to the Kovo VM, when /dev/kvm exists but this user cannot open it. It needs no linger, no
 * packages and no AppArmor profiles, so callers offer it first. Inside a container the group change cannot help.
 * @param {import('./linux-kvm.mjs').KvmCtx} ctx @param {string} user
 * @returns {Promise<{ kind: 'kvm_group', title: string, command: string } | { kind: 'none' }>}
 */
export async function kvmGroupRoute(ctx, user) {
  if ((await kvmAccess(ctx.fs)).kind !== 'denied' || (await idNamespace(ctx)).kind === 'some_ids') return { kind: 'none' }
  return {
    kind: 'kvm_group',
    title: `Use the Kovo VM instead (no other system change): ${await kvmGroupSteps(ctx, user)}, then run this there`,
    command: 'kovo setup --runtime vm --json',
  }
}
