// Linux sessions without a desktop seat (`su - <user>`, `sudo -u`, cron, some CI containers): no systemd user manager,
// no `/run/user/<uid>` and no user slice. Rootless dockerd's systemd cgroup driver needs both the user slice and the
// user bus, so without them every container start fails. Lingering gives the user a manager without a login; a
// background dockerd that still has neither uses the cgroupfs driver. Effects go through the injected `ctx`.
import { join } from 'node:path'
import { kvmAccess, kvmGroupSteps } from './linux-vm.mjs'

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
 * @param {{ fs: { access(path: string): Promise<void> } }} ctx
 * @param {string} path
 */
async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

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

/**
 * Extra dockerd args for a background (non-systemd) dockerd: cgroupfs unless the user slice AND the user bus under the
 * engine's runtime dir exist (the systemd driver creates container scopes through that bus, inside that slice).
 * @param {{ fs: { access(path: string): Promise<void> }, log(line: string): void }} ctx
 * @param {string} uid @param {string} xdg
 * @returns {Promise<readonly string[]>}
 */
export async function cgroupDriverArgs(ctx, uid, xdg) {
  if ((await exists(ctx, userSlice(uid))) && (await exists(ctx, join(xdg, 'bus')))) return []
  ctx.log(`linux runtime: no systemd user session (${userSlice(uid)} or ${join(xdg, 'bus')} missing); dockerd uses cgroupfs`)
  return CGROUPFS_ARGS
}

/**
 * Stop a live background dockerd and wait for it to exit (SIGKILL after the grace period).
 * @param {{ exec(cmd: string, args: string[], opts?: object): Promise<{ code: number, stderr: string }>,
 *   sleep(ms: number): Promise<void> }} ctx
 * @param {string} pid @param {() => Promise<boolean>} alive
 */
export async function stopDockerd(ctx, pid, alive) {
  await ctx.exec('kill', ['-TERM', pid], { timeoutMs: 10_000 })
  for (let i = 0; i < STOP_POLLS; i++) {
    if (!(await alive())) return
    await ctx.sleep(STOP_POLL_MS)
  }
  const kill = await ctx.exec('kill', ['-KILL', pid], { timeoutMs: 10_000 })
  if (kill.code !== 0 && (await alive())) throw new Error(`could not stop dockerd pid ${pid}: ${kill.stderr.trim()}`)
}

/**
 * The kvm-group route to the Kovo VM, when /dev/kvm exists but this user cannot open it. It needs no linger, no
 * packages and no AppArmor profiles, so callers offer it first.
 * @param {{ fs: { open(path: string, flags: string): Promise<{ close(): Promise<void> }> } }} ctx
 * @param {string} user
 * @returns {Promise<{ kind: 'kvm_group', title: string, command: string } | { kind: 'none' }>}
 */
export async function kvmGroupRoute(ctx, user) {
  if ((await kvmAccess(ctx.fs)).kind !== 'denied') return { kind: 'none' }
  return {
    kind: 'kvm_group',
    title: `Use the Kovo VM instead (no other system change): ${kvmGroupSteps(user)}, then run this there`,
    command: 'kovo setup --runtime vm --json',
  }
}
