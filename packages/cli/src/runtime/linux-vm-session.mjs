// Keep the Kovo VM running when the user logs out. QEMU starts in the login session (a terminal's process), and systemd ends
// that with the session. So Kovo turns lingering on, which keeps this user's systemd manager running without a login, and
// hands the QEMU process to that manager as the scope `kovo-vm.scope`. The process moves as it is: a VM that an older Kovo
// started moves without a restart, and QEMU keeps the kvm group of the login that started it, which the manager may lack.
// QEMU's pidfile stays the one answer to "does it run": the scope goes by itself when QEMU ends.
import { logBackground, useSystemd } from './linux-engine.mjs'
import { identity, readOrNull, run } from './linux-host.mjs'

export const VM_SCOPE = 'kovo-vm.scope'
const MOVE_POLLS = 20
const MOVE_POLL_MS = 100

/**
 * @typedef {{ kind: 'stays' } | { kind: 'ends_at_logout', notice: string }} VmSession does the VM outlive the login?
 *   `notice`: the one sentence for the user
 */

/** @type {VmSession} */
export const ENDS_AT_LOGOUT = Object.freeze({
  kind: 'ends_at_logout',
  notice: 'If you log out of this computer, Kovo stops, and a scan that is running is lost.',
})

/** The kernel's own answer: the process's cgroup. */
const inScope = async (ctx, pid) => ((await readOrNull(ctx, `/proc/${pid}/cgroup`)) ?? '').split('\n').some(line => line.endsWith(`/${VM_SCOPE}`))

/**
 * Move the running VM out of the login session. When that is not possible it keeps running where it is, and
 * `~/.kovo/logs/setup.log` has the reason.
 * @param {import('./linux-vm.mjs').VmCtx} ctx @param {number} pid QEMU @returns {Promise<VmSession>}
 */
export async function outliveLogin(ctx, pid) {
  const host = /** @type {any} */ (ctx)
  if (!(await useSystemd(host, await identity(host), 'vm'))) return ENDS_AT_LOGOUT
  if (await inScope(ctx, pid)) return { kind: 'stays' }
  const manager = 'org.freedesktop.systemd1'
  const moved = await run(host, 'busctl', [
    '--user', 'call', manager, '/org/freedesktop/systemd1', `${manager}.Manager`, 'StartTransientUnit', 'ssa(sv)a(sa(sv))',
    VM_SCOPE, 'fail',
    '3', 'Description', 's', 'Kovo VM', 'CollectMode', 's', 'inactive-or-failed', 'PIDs', 'au', '1', String(pid),
    '0',
  ])
  // The call only queues the move.
  for (let i = 0; moved.code === 0 && i < MOVE_POLLS; i++) {
    if (await inScope(ctx, pid)) return { kind: 'stays' }
    await ctx.sleep(MOVE_POLL_MS)
  }
  const why = moved.code === 0 ? `systemd did not move process ${pid}` : moved.stderr.trim() || `busctl exited ${moved.code}`
  await logBackground(host, 'vm', 'scope=failed', why)
  return ENDS_AT_LOGOUT
}
