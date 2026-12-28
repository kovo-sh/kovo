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
import { guestLabsScript } from './linux-lab-shutdown.mjs'
import { VM_SCOPE } from './linux-vm-session.mjs'
import { GUEST_USER, sshOptions } from './linux-vm-ssh.mjs'

export const VM_POWEROFF = 'kovo-vm-poweroff.service'
const START_POLLS = 20
const START_POLL_MS = 100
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

// The labs' data goes to the disk at once: the limit of the host can end the VM before the guest has stopped the rest.
const OPENRC_SERVICE = `#!/sbin/openrc-run
description="Kovo: stops the labs in order before Docker ends"
depend() {
  after docker
}
start() {
  return 0
}
stop() {
  ebegin "Stopping the labs"
  ${LABS_SCRIPT} stop
  sync
  eend 0
}`

/** Command for the guest, once its Docker answers: stop the labs in order from now on, and start those the last stop ended. */
export const guestLabsCommand = () =>
  asCommand([
    'set -eu',
    `mkdir -p /usr/local/sbin ${LABS_DIR}`,
    ...writeFile(LABS_SCRIPT, '0755', guestLabsScript(`${LABS_DIR}/labs-to-start`)),
    ...writeFile(`/etc/init.d/${LABS_SERVICE}`, '0755', OPENRC_SERVICE),
    `rc-update add ${LABS_SERVICE} default >/dev/null`,
    `rc-service --ifstopped ${LABS_SERVICE} start`,
    `${LABS_SCRIPT} start`,
  ].join('\n'))
