// @ts-check
// The Kovo VM as a sandbox runtime (detect / ensureRunning / install / cleanup), the Linux default: Alpine QEMU
// artifacts (`vm-artifacts.mjs`) boot a small Docker guest (`linux-vm.mjs`), and Kovo's pinned host clients
// (`linux-clients.mjs` `installClients`) drive its Docker through the 0600 forwarded socket `~/.kovo/run/docker.sock`.
// Long work reports through `ctx.notice({ kind: 'progress', ... })`, which the setup runtime job publishes.
import { cpus, totalmem } from 'node:os'
import { join } from 'node:path'
import { ENGINE_VERSION_ARGS, engineAnswer, NO_CLIENT, notStarted } from './docker-answer.mjs'
import { clientsInstalled, installClients, kovoClientsReady } from './linux.mjs'
import { programRuns } from './linux-clients.mjs'
import { engineEnv, exists, run } from './linux-host.mjs'
import * as vm from './linux-vm.mjs'
import { assertNever } from './linux-vm-qemu.mjs'
import { updateKovo } from '../install-behind.mjs'
// @ts-expect-error `vm-artifacts.d.mts` names only what the server reads.
import { ensureVmArtifacts } from './vm-artifacts.mjs'

export const VM_ENGINE = 'kovo-vm'
const NATIVE_COMMAND = 'kovo setup --runtime native --json'
/** Runtime-job steps of a first install: download the VM, install the client tools, boot the guest. */
const INSTALL_STEPS = 3
const MB = 1024 * 1024

/**
 * @typedef {import('./linux.mjs').RuntimeCtx & {
 *   interruptedScans(): Promise<import('./linux.mjs').ScanUse>,
 *   serverReachesDocker(): Promise<boolean | null>,
 * }} VmHost the runtime host context (`runtime/index.mjs`)
 * @typedef {import('./linux.mjs').ClientReady & {
 *   publish(forward: { hostPort: number, guestPort: number }): Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>,
 *   unpublishAll(): Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>,
 * }} VmReady
 * @typedef {VmReady & { session: import('./linux-vm-session.mjs').VmSession, restart: import('./sick-vm.mjs').Restart }} VmStarted
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ kind: 'missing', state: 'no_disk' | 'programs_damaged', plan: string }} VmMissing what a start finds missing:
 *   the VM itself, or only Kovo's docker, compose or buildx, with the VM's disk still there. `plan` is for people only
 * @typedef {VmMissing | { kind: 'blocked', reason: string, remediation: Remediation[] }} NotReady
 * @typedef {{ cpus: number, memoryMb: number, diskGb: number }} VmSize
 * @typedef {{
 *   vmStatus: typeof vm.vmStatus, startVm: typeof vm.startVm, stopVm: typeof vm.stopVm, removeVm: typeof vm.removeVm,
 *   forwardPort: typeof vm.forwardPort, closeForwards: typeof vm.closeForwards, reconnect: typeof vm.reconnect,
 *   vmProvenOff: typeof vm.vmProvenOff, ensureVmArtifacts: typeof ensureVmArtifacts,
 *   clientsInstalled: typeof clientsInstalled, installClients: (ctx: VmHost) => Promise<void>,
 *   net: () => import('./linux-vm.mjs').VmNet, size: () => VmSize,
 * }} VmPorts
 */

/** Guest size from the host: 2-4 vCPUs, half the RAM within 2-8 GiB, a sparse 64 GB disk. @returns {VmSize} */
function hostSize() {
  const memoryMb = Math.min(8192, Math.max(2048, Math.floor(totalmem() / MB / 2)))
  return { cpus: Math.min(4, Math.max(2, cpus().length)), memoryMb, diskGb: 64 }
}

/** @type {VmPorts} */
export const VM_PORTS = Object.freeze({
  vmStatus: vm.vmStatus,
  startVm: vm.startVm,
  stopVm: vm.stopVm,
  removeVm: vm.removeVm,
  forwardPort: vm.forwardPort,
  closeForwards: vm.closeForwards,
  reconnect: vm.reconnect,
  vmProvenOff: vm.vmProvenOff,
  ensureVmArtifacts,
  clientsInstalled,
  installClients: ctx => installClients(ctx),
  net: vm.nodeVmNet,
  size: hostSize,
})

/** @param {VmPorts} ports */
export function createVmRuntime(ports) {
  /** @param {VmHost} host @returns {import('./linux-vm.mjs').VmCtx} */
  const vmCtx = host => ({
    exec: host.exec,
    fs: /** @type {any} */ (host.fs),
    net: ports.net(),
    homedir: host.homedir,
    env: host.env,
    sleep: host.sleep,
    now: host.now,
    notice: host.notice,
    interruptedScans: host.interruptedScans,
    serverReachesDocker: host.serverReachesDocker,
    beforeRestart: host.beforeRestart,
    log: host.log,
  })
  /** @param {VmHost} host @returns {VmReady} */
  const ready = host => ({
    ...kovoClientsReady(host.homedir, VM_ENGINE, `unix://${vm.vmPaths(host.homedir).dockerSocket}`),
    publish: forward => ports.forwardPort(vmCtx(host), forward),
    unpublishAll: () => ports.closeForwards(vmCtx(host)),
  })

  /** Verified VM artifacts (idempotent: a stamped install is only re-checked). @param {VmHost} host */
  const artifactsFor = async host => {
    const artifacts = await ports.ensureVmArtifacts(
      { fetch: /** @type {any} */ (host.fetch), fs: /** @type {any} */ (host.fs), log: host.log },
      { kovoHome: join(host.homedir, '.kovo'), onProgress: downloadProgress(host) },
    )
    if (artifacts.kind !== 'failed' || !artifacts.outdatedPins) return artifacts
    const advice = updateKovo({ platform: 'linux', env: host.env }, 'then run `kovo setup --json`')
    return { ...artifacts, reason: `${artifacts.reason} To get one: ${advice}.` }
  }

  /**
   * Boot (or attach to) the VM. @param {VmHost} host
   * @param {Awaited<ReturnType<typeof ensureVmArtifacts>>} artifacts @param {number} step job step of the boot
   * @param {{ onlyExisting?: true }} disk
   */
  async function boot(host, artifacts, step, disk) {
    if (artifacts.kind === 'failed') return vmBlocked(artifacts.reason, artifacts.remediation)
    const onProgress = message => host.notice({ kind: 'progress', label: progressLabel(message), step, total: INSTALL_STEPS })
    const started = await ports.startVm(vmCtx(host), artifacts, { ...ports.size(), ...disk, onProgress })
    if (started.kind === 'failed') return vmBlocked(started.reason, started.remediation)
    return { ...ready(host), session: started.session, restart: started.restart }
  }

  return {
    /** @param {VmHost} host @returns {Promise<VmReady | VmMissing | { kind: 'missing', state: 'stopped', plan: string }>} */
    async detect(host) {
      const status = await ports.vmStatus(vmCtx(host))
      if (status.kind === 'absent') return NO_DISK
      if (status.kind !== 'running') return { kind: 'missing', state: 'stopped', plan: 'The Kovo VM is stopped; Kovo will start it.' }
      if (!(await ports.clientsInstalled(host))) return PROGRAMS_DAMAGED
      return ready(host)
    },
    /**
     * The VM for a command that only looks: it is not started. Where another command has its turn while it is on, that goes first.
     * A Docker that answers is on, whatever files of Kovo's are gone: they only say why one does not.
     * @param {VmHost} host @returns {Promise<VmReady | import('./docker-answer.mjs').NotStarted>}
     */
    async look(host) {
      const found = ready(host)
      const [command, ...args] = found.dockerArgv([...ENGINE_VERSION_ARGS])
      // Without the socket there is nobody to ask.
      const answers = async () => (await exists(host, vm.vmPaths(host.homedir).dockerSocket)) &&
        engineAnswer(await run(host, command, args, engineEnv(host, found.dockerHost))).kind === 'answers'
      if (await answers()) return found
      const canAsk = await programRuns(host, 'kovo_docker', 'docker')
      if (canAsk && (await ports.reconnect(vmCtx(host))) && (await answers())) return found
      const why = canAsk ? 'its Docker does not answer' : NO_CLIENT
      // Only now: a command that had the turn may have stopped it.
      const status = await ports.vmStatus(vmCtx(host))
      switch (status.kind) {
        case 'absent':
        case 'stopped':
          return notStarted((await ports.vmProvenOff(vmCtx(host)))
            ? "Kovo's virtual machine is off"
            : `Kovo cannot tell whether its virtual machine is on, and ${why}`)
        case 'running':
        case 'degraded':
          return notStarted(`Kovo's virtual machine is on, and ${why}`)
        default:
          return assertNever(status)
      }
    },
    /**
     * Start the installed VM when it is stopped (e.g. after a host reboot) or attach to the running one (clock resync,
     * Docker socket forward), which is restarted when it stays sick. Every stack command resolves its engine through this, so any `kovo` command revives it.
     * @param {VmHost} host @returns {Promise<VmStarted | NotReady>}
     */
    async ensureRunning(host) {
      const status = await ports.vmStatus(vmCtx(host))
      if (status.kind === 'absent') return NO_DISK
      if (!(await ports.clientsInstalled(host))) return PROGRAMS_DAMAGED
      return boot(host, await artifactsFor(host), 1, { onlyExisting: true })
    },
    /** First install: download + verify the VM, install the client tools, boot and provision. @param {VmHost} host */
    async install(host) {
      host.notice({ kind: 'progress', label: 'downloading the Kovo VM', step: 1, total: INSTALL_STEPS })
      const artifacts = await artifactsFor(host)
      if (artifacts.kind === 'failed') return vmBlocked(artifacts.reason, artifacts.remediation)
      host.notice({ kind: 'progress', label: 'installing the Docker client tools', step: 2, total: INSTALL_STEPS })
      try {
        await ports.installClients(host)
      } catch (error) {
        return vmBlocked(`Installing Kovo's Docker client tools failed: ${/** @type {any} */ (error)?.message ?? error}`, [
          { title: 'Check the network connection, then resume setup', command: 'kovo setup --json' },
        ])
      }
      return boot(host, artifacts, 3, {})
    },
    /** The VM's state, without starting it (`kovo status`). @param {VmHost} host */
    status: host => ports.vmStatus(vmCtx(host)),
    /** Stop the VM, keeping its disk (uninstall without --purge). @param {VmHost} host */
    async stop(host) {
      if ((await ports.vmStatus(vmCtx(host))).kind === 'absent') return /** @type {const} */ ({ kind: 'stopped', how: 'not_running' })
      return ports.stopVm(vmCtx(host))
    },
    /**
     * Stop the VM and delete only Kovo's VM files.
     * @param {VmHost} host @returns {Promise<{ kind: 'removed', removed: string[] } | { kind: 'failed', reason: string }>}
     */
    async remove(host) {
      if ((await ports.vmStatus(vmCtx(host))).kind === 'absent') return { kind: 'removed', removed: [] }
      return ports.removeVm(vmCtx(host))
    },
  }
}

/** @type {VmMissing} */
const PROGRAMS_DAMAGED = Object.freeze({
  kind: 'missing',
  state: 'programs_damaged',
  plan: 'Kovo\'s Docker client tools are missing or damaged; Kovo will put them back.',
})

/** @type {VmMissing} */
const NO_DISK = Object.freeze({
  kind: 'missing',
  state: 'no_disk',
  plan: 'Kovo will download QEMU and an Alpine Linux guest (official Alpine packages, pinned and SHA-256 verified) into ' +
    '~/.kovo and start a small VM with Docker inside (no password needed).',
})

/** @returns {NotReady} */
function vmBlocked(reason, remediation) {
  return {
    kind: 'blocked',
    reason,
    remediation: [...remediation, { title: 'Or use Docker on this machine instead of the Kovo VM', command: NATIVE_COMMAND }],
  }
}

/** linux-vm progress sentences ("Booting the Kovo VM.") as job labels ("booting the Kovo VM"). */
function progressLabel(message) {
  const text = message.trim().replace(/\.$/, '')
  return text.slice(0, 1).toLowerCase() + text.slice(1)
}

/** Download progress as a job label, published once per whole percent (each chunk would rewrite the job file). */
function downloadProgress(host) {
  let last = -1
  return event => {
    if (event.step !== 'download') return
    const percent = Math.floor((event.overallBytes / Math.max(1, event.overallTotalBytes)) * 100)
    if (percent === last) return
    last = percent
    const label = `downloading the Kovo VM (${Math.round(event.overallBytes / MB)} of ${Math.round(event.overallTotalBytes / MB)} MB)`
    host.notice({ kind: 'progress', label, step: 1, total: INSTALL_STEPS })
  }
}
