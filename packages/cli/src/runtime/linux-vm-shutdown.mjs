// Kovo's VM shuts down in order when the user's systemd manager ends: at a shutdown or restart of the computer, and at a logout
// when lingering is off by then. Without this, systemd ends QEMU (`kovo-vm.scope`) with a signal, a power cut for the guest.
//
//   on the host    `kovo-vm-poweroff.service` does nothing while the VM runs. It is bound to the scope and ordered after it, and
//                  systemd stops units in the reverse order: so its stop command, which asks the guest to power off and waits until
//                  QEMU has ended, comes before the signal. It is a transient unit like the scope: no file is left behind, and it
//                  goes with the VM, however that ends.
//   in the guest   the OpenRC service `kovo-labs` stops the labs, each in the order of its services, before OpenRC stops Docker,
//                  which stops Kovo.
//
// The guest is asked over ssh and not by QEMU's power button: ssh says whether the guest took the order. One that cannot take it
// (it still boots, or is sick) is ended by systemd at once, as before.
// Neither has a time limit. The limit is the system's own, for the whole user manager: `TimeoutStopSec=` of `user@.service`, 120 s
// in systemd, less on some distributions. What still runs then is killed: a power cut again, for what had not stopped yet.
import { asCommand, writeFile } from './lab-wall.mjs'
import { logBackground } from './linux-engine.mjs'
import { run, systemPath } from './linux-host.mjs'
import { guestLabsScript, launchScript, TAKE_OFF_TALK, takeOffScript } from './linux-lab-shutdown.mjs'
import { VM_SCOPE } from './linux-vm-session.mjs'
import { GUEST_USER, ssh, sshOptions } from './linux-vm-ssh.mjs'
import { readStopTimes, stopLine } from './stop-wait.mjs'

export const VM_POWEROFF = 'kovo-vm-poweroff.service'
const START_POLLS = 20
const START_POLL_MS = 100
/** For a command that takes as long as it takes. */
const NO_TIMEOUT = 0
/** The exit code of ssh itself, when it did not get through or its connection broke. No script here ends with it. */
const SSH_FAILED = 255
/** systemd's `infinity`. */
const NO_LIMIT = '18446744073709551615'

/** `$0`: QEMU's process, `$@`: the command that asks the guest. When the guest does not take the order, systemd ends QEMU. */
const POWER_OFF = 'kill -0 "$0" 2>/dev/null || exit 0; "$@" || exit; while kill -0 "$0" 2>/dev/null; do sleep 0.2; done'

/**
 * Make systemd power the guest off before it ends the VM's scope. A failure leaves the VM as it is, and
 * `~/.kovo/logs/setup.log` has the reason.
 * @param {import('./linux-vm.mjs').VmCtx} ctx @param {import('./linux-vm-disk.mjs').VmPaths} p
 * @param {number} pid QEMU, in its scope @param {number} sshPort
 */
export async function powerOffFirst(ctx, p, pid, sshPort) {
  const host = /** @type {any} */ (ctx)
  const isActive = async () => (await run(host, 'systemctl', ['--user', 'is-active', VM_POWEROFF])).code === 0
  if (await isActive()) return
  const stop = ['/bin/sh', '-c', POWER_OFF, String(pid), 'ssh', ...sshOptions(p, sshPort), `${GUEST_USER}@127.0.0.1`, 'poweroff']
  const properties = [
    ['Description', 's', 'Shuts the Kovo VM down in order'],
    ['CollectMode', 's', 'inactive-or-failed'],
    ['BindsTo', 'as', '1', VM_SCOPE],
    ['After', 'as', '1', VM_SCOPE],
    ['Type', 's', 'oneshot'],
    ['RemainAfterExit', 'b', 'true'],
    ['TimeoutStopUSec', 't', NO_LIMIT],
    // A user service does not get the user's own PATH.
    ['Environment', 'as', '1', `PATH=${systemPath(host)}`],
    ['ExecStop', 'a(sasb)', '1', stop[0], String(stop.length), ...stop, 'false'],
  ]
  const manager = 'org.freedesktop.systemd1'
  // `--`: busctl takes options anywhere, also those of the stop command.
  const made = await run(host, 'busctl', [
    '--user', '--', 'call', manager, '/org/freedesktop/systemd1', `${manager}.Manager`, 'StartTransientUnit', 'ssa(sv)a(sa(sv))',
    VM_POWEROFF, 'fail', String(properties.length), ...properties.flat(), '0',
  ])
  // The call only queues the start.
  for (let i = 0; made.code === 0 && i < START_POLLS; i++) {
    if (await isActive()) return
    await ctx.sleep(START_POLL_MS)
  }
  const why = made.code === 0 ? `systemd did not start ${VM_POWEROFF}` : made.stderr.trim() || `busctl exited ${made.code}`
  await logBackground(host, 'vm', 'power_off=failed', why)
}

const LABS_SCRIPT = '/usr/local/sbin/kovo-labs'
const LABS_SERVICE = 'kovo-labs'
const LABS_DIR = '/var/lib/kovo'
const LABS_TO_START = `${LABS_DIR}/labs-to-start`
/** There while the guest stops its labs, and gone after a power cut: OpenRC has a tmpfs on /run. */
const STOPPING = '/run/kovo-labs-stopping'

// While the labs stop, Kovo asks over ssh how far that is: so sshd stops after them.
// The labs' data goes to the disk at once: the limit of the host can end the VM before the guest has stopped the rest.
const OPENRC_SERVICE = `#!/sbin/openrc-run
description="Kovo: stops the labs in order before Docker ends"
depend() {
  after docker sshd
}
start() {
  return 0
}
stop() {
  ebegin "Stopping the labs"
  ${LABS_SCRIPT} stop
  sync
  rm -f ${STOPPING} ${STOPPING}.new
  eend 0
}`

/**
 * Command for the guest, once its Docker answers: stop the labs in order from now on, and start those the last stop ended. It does not
 * wait for them: Docker can be used meanwhile, and the guest goes on by itself, however long that takes. The next command goes on
 * with a start that was cut off.
 */
export const guestLabsCommand = () =>
  asCommand([
    'set -eu',
    `mkdir -p /usr/local/sbin ${LABS_DIR}`,
    ...writeFile(LABS_SCRIPT, '0755', guestLabsScript(LABS_TO_START, STOPPING)),
    ...writeFile(`/etc/init.d/${LABS_SERVICE}`, '0755', OPENRC_SERVICE),
    `rc-update add ${LABS_SERVICE} default >/dev/null`,
    `rc-service --ifstopped ${LABS_SERVICE} start`,
    `setsid ${LABS_SCRIPT} resume </dev/null >${LABS_DIR}/start.log 2>&1 &`,
  ].join('\n'))

/**
 * The guest's list of the containers that it still has to start. `takeOff` goes over one connection for as long as it waits. ssh can
 * outlive Kovo, and its connection with it, but not the pipe from Kovo to ssh: the script in the guest reads the end of that.
 * @param {Pick<import('./linux-vm.mjs').VmCtx, 'exec'>} ctx @param {import('./linux-vm-disk.mjs').VmPaths} p @param {number} sshPort
 */
export const guestStartList = (ctx, p, sshPort) => ({
  read: () => ssh(ctx, p, sshPort, [`cat ${LABS_TO_START} 2>/dev/null || true`]),
  /** @param {string[]} ids */
  takeOff: async ids => {
    const done = await ssh(ctx, p, sshPort, [takeOffScript(LABS_TO_START, ids)], NO_TIMEOUT, TAKE_OFF_TALK)
    if (done.code !== SSH_FAILED) return done
    return { ...done, stderr: `Kovo lost the connection to its VM${done.stderr.trim() === '' ? '' : `: ${done.stderr.trim()}`}` }
  },
  launching: () => ssh(ctx, p, sshPort, [launchScript(LABS_TO_START)]),
})

/**
 * Does the guest stop its labs right now?
 * @param {import('./linux-vm.mjs').VmCtx} ctx @param {import('./linux-vm-disk.mjs').VmPaths} p @param {number | null} sshPort null:
 *   Kovo does not know it
 * @returns {Promise<{ kind: 'stopping', since: number, times: import('./stop-wait.mjs').StopTimes } | { kind: 'not_stopping' }
 *   | { kind: 'silent' }>} `since`: by the host's clock; `silent`: the guest does not answer
 */
export async function guestLabs(ctx, p, sshPort) {
  if (sshPort === null) return { kind: 'silent' }
  const { stdout } = await ssh(ctx, p, sshPort, [`date +%s; cat ${STOPPING} 2>/dev/null || echo no`])
  // The time in the guest, then the file: when the stop began, and the stop times.
  const said = /^(\d+)\n(?:no|(\d+)\n?([^]*))\n?$/.exec(stdout)
  if (said === null) return { kind: 'silent' }
  const [, now, began, times] = said
  if (began === undefined) return { kind: 'not_stopping' }
  return { kind: 'stopping', since: ctx.now() - (Number(now) - Number(began)) * 1_000, times: readStopTimes(times) }
}

/**
 * One line about a guest that stops its labs. @param {Extract<Awaited<ReturnType<typeof guestLabs>>, { kind: 'stopping' }>} labs
 * @param {number} pid QEMU @param {number} now
 */
export const guestStopLine = ({ since, times }, pid, now) => stopLine({
  what: "Kovo's VM to shut down",
  since,
  doing: 'it first stops the labs in it, each in its own order',
  times,
  force: `kill -KILL ${pid}`,
}, now)
