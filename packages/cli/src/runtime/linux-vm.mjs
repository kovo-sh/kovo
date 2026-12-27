// Linux Kovo VM lifecycle: a small Alpine guest with Docker inside, run by an unprivileged QEMU (artifacts from
// `vm-artifacts.mjs`) with user-mode networking. QEMU daemonizes itself (`-daemonize` + pidfile), so every process
// effect is a plain awaited `ctx.exec`. The guest's Docker socket reaches the host only as a 0600 unix socket
// (`~/.kovo/run/docker.sock`) through an `ssh -L` ControlMaster with a Kovo-generated key; Docker is never exposed on
// host TCP and every QEMU port forward binds 127.0.0.1. Every boot serves the cloud-init NoCloud seed over loopback
// HTTP (slirp maps the guest's 10.0.2.2 to host loopback): the first boot provisions from it, and later boots find their
// datasource at once instead of probing cloud metadata services until sshd's window is gone. The seed is public data.
// Every process / file / socket effect goes through the injected `ctx`, so tests fake all of it.
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import { createServer as createHttpServer } from 'node:http'
import { createConnection, createServer as createNetServer } from 'node:net'
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { readUsernsRepair, usernsRepairCommand } from './chromium-userns.mjs'
import { humanMonitorCommand, openQmpSession } from './qmp.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env?: Record<string, string | undefined>, timeoutMs?: number }} ExecOptions
 * @typedef {{
 *   readFile(path: string, enc: 'utf8'): Promise<string>,
 *   writeFile(path: string, data: string, opts?: { mode?: number }): Promise<void>,
 *   mkdir(path: string, opts: { recursive: true, mode?: number }): Promise<unknown>,
 *   rm(path: string, opts: { recursive: true, force: true }): Promise<void>,
 *   access(path: string): Promise<void>,
 *   chmod(path: string, mode: number): Promise<void>,
 *   open(path: string, flags: string): Promise<{ close(): Promise<void> }>,
 * }} VmFs
 * @typedef {{
 *   connectUnix(path: string): Promise<import('./qmp.mjs').QmpStream>,
 *   serveHttp(routes: Record<string, string>): Promise<{ port: number, close(): Promise<void> }>,
 *   freeLoopbackPort(): Promise<number>,
 * }} VmNet
 * @typedef {{
 *   exec(cmd: string, args: string[], opts?: ExecOptions): Promise<ExecResult>,
 *   fs: VmFs,
 *   net: VmNet,
 *   homedir: string,
 *   sleep(ms: number): Promise<void>,
 *   log(line: string): void,
 * }} VmCtx
 * @typedef {{ argv: string[], env: Record<string, string> }} Launcher
 * @typedef {import('./vm-artifacts.mjs').VmArch} VmArch
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string,
 *   firmware: string }} VmArtifacts
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ cpus: number, memoryMb: number, diskGb: number, onProgress: (message: string) => void }} StartOptions
 * @typedef {'kvm' | 'tcg'} Accel
 * @typedef {{ hostPort: number, guestPort: number }} Forward
 * @typedef {{ sshPort: number, accel: Accel, forwards: Forward[] }} RunState
 * @typedef {{ kind: 'running', dockerHost: string, qmpSocket: string, pid: number }} Running
 * @typedef {Running | { kind: 'failed', reason: string, remediation: Remediation[] }} StartResult
 * @typedef {Running | { kind: 'degraded', pid: number, reason: string } | { kind: 'stopped' } | { kind: 'absent' }}
 *   VmStatus
 * @typedef {{ kind: 'stopped', how: 'powerdown' | 'killed' | 'not_running' } | { kind: 'failed', reason: string }}
 *   StopResult
 */

export const RESUME_COMMAND = 'kovo setup --json'
/** slirp's fixed host address as seen from inside the guest. */
export const SLIRP_HOST_ADDR = '10.0.2.2'
export const GUEST_NET_ID = 'net0'
const KVM_DEVICE = '/dev/kvm'
const SSH_HOST_ALIAS = 'kovo-vm'
const GUEST_DOCKER_SOCKET = '/var/run/docker.sock'
/** Guest login: the guest is Kovo's own single-purpose VM, and Docker access is root-equivalent anyway. */
const GUEST_USER = 'root'
const READY_CHECK = "docker info --format '{{.ServerVersion}}' && docker compose version --short"

const LOGIN_CHECK = 'true'

const READY_POLL_MS = 2_000
/**
 * Poll budgets (attempts x READY_POLL_MS). `login` bounds the wait for Kovo's ssh login on every boot (sshd starts
 * before the first boot installs packages), so a guest whose sshd refuses fails in minutes, not after the Docker budget.
 * The rest bound the wait for Docker once logged in: first boot installs packages; TCG is ~12x slower than KVM.
 */
const READY_ATTEMPTS = Object.freeze({
  login: Object.freeze({ kvm: 60, tcg: 300 }),
  firstBoot: Object.freeze({ kvm: 300, tcg: 900 }),
  boot: Object.freeze({ kvm: 90, tcg: 300 }),
  attach: Object.freeze({ kvm: 15, tcg: 30 }),
})
const QEMU_LAUNCH_TIMEOUT_MS = 60_000
const QEMU_IMG_TIMEOUT_MS = 60_000
const SSH_TIMEOUT_MS = 30_000
const POWERDOWN_POLLS = 60
const POWERDOWN_POLL_MS = 1_000
const KILL_POLLS = 10
const LOG_TAIL_LINES = 15

/** All Kovo VM paths, derived from the home directory. */
export function vmPaths(home) {
  const kovo = join(home, '.kovo')
  const vm = join(kovo, 'vm')
  const run = join(kovo, 'run')
  const logs = join(kovo, 'logs')
  return {
    vm,
    disk: join(vm, 'disk.qcow2'),
    instance: join(vm, 'instance.json'),
    provisioned: join(vm, 'provisioned.json'),
    sshKey: join(vm, 'id_ed25519'),
    sshPub: join(vm, 'id_ed25519.pub'),
    knownHosts: join(vm, 'known_hosts'),
    run,
    qmpSocket: join(run, 'vm-qmp.sock'),
    pidfile: join(run, 'vm.pid'),
    runState: join(run, 'vm.json'),
    sshControl: join(run, 'vm-ssh.ctl'),
    dockerSocket: join(run, 'docker.sock'),
    logs,
    serialLog: join(logs, 'vm.log'),
    sshLog: join(logs, 'vm-ssh.log'),
  }
}

/** Run-directory files a booted VM creates; `stopVm` / `removeVm` delete exactly these. */
function runFiles(p) {
  return [p.qmpSocket, p.pidfile, p.runState, p.sshControl, p.dockerSocket]
}

/**
 * Can this user open /dev/kvm read-write, exactly what QEMU will do?
 * @param {{ open(path: string, flags: string): Promise<{ close(): Promise<void> }> }} fs
 * @returns {Promise<{ kind: 'usable' } | { kind: 'absent' } | { kind: 'denied' } | { kind: 'error', detail: string }>}
 */
export async function kvmAccess(fs) {
  try {
    const handle = await fs.open(KVM_DEVICE, 'r+')
    await handle.close()
    return { kind: 'usable' }
  } catch (error) {
    const code = /** @type {any} */ (error)?.code
    if (code === 'ENOENT') return { kind: 'absent' }
    if (code === 'EACCES' || code === 'EPERM') return { kind: 'denied' }
    return { kind: 'error', detail: String(code ?? /** @type {any} */ (error)?.message ?? error) }
  }
}

/**
 * The admin step that lets `user` use the Kovo VM: the kvm group, then a NEW login shell (group membership is read at
 * login). Literal user name: in an admin's root shell (`su`), `$USER` is root.
 * @param {string} user
 */
export function kvmGroupSteps(user) {
  const name = /^[\w.-]+$/.test(user) ? user : `'${user.replaceAll("'", `'"'"'`)}'`
  return `have an admin run \`sudo usermod -aG kvm ${name}\` once, then start a new login shell (\`su - ${name}\`)`
}

/**
 * Can this user run hardware-accelerated VMs? Opens /dev/kvm read-write, exactly what QEMU will do.
 * @param {VmCtx} ctx
 * @returns {Promise<{ kind: 'kvm' } | { kind: 'no_kvm', reason: string }>}
 */
export async function probeKvm(ctx) {
  const access = await kvmAccess(ctx.fs)
  switch (access.kind) {
    case 'usable':
      return { kind: 'kvm' }
    case 'absent':
      return {
        kind: 'no_kvm',
        reason:
          'This machine has no /dev/kvm: hardware virtualization is off in the firmware (BIOS/UEFI) settings or ' +
          'not offered to this machine.',
      }
    case 'denied': {
      const user = userInfo().username
      return {
        kind: 'no_kvm',
        reason:
          `Your user (${user}) cannot open /dev/kvm. To use the Kovo VM, ${kvmGroupSteps(user)}; ` +
          `logging into this machine's desktop session as ${user} also grants access.`,
      }
    }
    case 'error':
      return { kind: 'no_kvm', reason: `Kovo could not open /dev/kvm: ${access.detail}` }
    default:
      throw new Error(`unhandled /dev/kvm access: ${JSON.stringify(/** @type {never} */ (access))}`)
  }
}

/**
 * Start (or attach to) the Kovo VM and forward its Docker socket. The first start creates a qcow2 overlay on the
 * base image and provisions the guest; later starts reuse the disk. An already-running VM gets its clock resynced
 * (it may have slept through a host suspend) and its Docker forward re-established.
 * @param {VmCtx} ctx
 * @param {VmArtifacts} artifacts
 * @param {StartOptions} opts
 * @returns {Promise<StartResult>}
 */
export async function startVm(ctx, artifacts, opts) {
  const p = vmPaths(ctx.homedir)
  try {
    if ((await ctx.exec('ssh', ['-V'], { timeoutMs: SSH_TIMEOUT_MS })).code !== 0) {
      return failed('The OpenSSH client (`ssh`) is missing; Kovo reaches its VM through it.', [
        { title: 'Install the OpenSSH client (package openssh-client), then resume setup', command: RESUME_COMMAND },
      ])
    }
    const status = await vmStatus(ctx)
    const provisioned = status.kind !== 'absent' && (await exists(ctx, p.provisioned))
    if (status.kind === 'running' && provisioned) return await attach(ctx, p, opts)
    if (status.kind === 'running' || status.kind === 'degraded') {
      opts.onProgress(
        status.kind === 'degraded' ? `Restarting the Kovo VM (${status.reason}).` : 'Restarting an unfinished VM.',
      )
      const stopped = await stopVm(ctx)
      if (stopped.kind === 'failed') return failed(stopped.reason, retry())
    }
    return await boot(ctx, p, artifacts, opts, !provisioned)
  } catch (error) {
    return failed(`Kovo VM start failed: ${error?.message ?? error}`, retry())
  }
}

/** @returns {Promise<StartResult>} */
async function boot(ctx, p, artifacts, opts, firstBoot) {
  for (const dir of [p.vm, p.run, p.logs]) await ctx.fs.mkdir(dir, { recursive: true, mode: 0o700 })
  const publicKey = await ensureKeypair(ctx, p)
  if (firstBoot) {
    opts.onProgress('Creating the Kovo VM disk.')
    const created = await createDisk(ctx, p, artifacts, opts.diskGb)
    if (created.kind === 'failed') return created
  }
  const kvm = await probeKvm(ctx)
  /** @type {Accel} */
  const accel = kvm.kind === 'kvm' ? 'kvm' : 'tcg'
  if (kvm.kind === 'no_kvm') {
    opts.onProgress(`${kvm.reason} Falling back to SLOW software emulation (TCG, about 12x slower).`)
  }
  const instance = JSON.parse(await ctx.fs.readFile(p.instance, 'utf8'))
  const sshPort = await ctx.net.freeLoopbackPort()
  const seed = await ctx.net.serveHttp(cloudInitSeed({ instanceId: instance.instanceId, publicKey }))
  try {
    opts.onProgress(firstBoot ? 'Booting and provisioning the Kovo VM (first boot).' : 'Booting the Kovo VM.')
    const { arch, firmware } = artifacts
    const argv = [
      ...artifacts.qemu.argv,
      ...qemuArgs(p, { arch, accel, cpus: opts.cpus, memoryMb: opts.memoryMb, sshPort, firmware }),
      '-smbios', `type=1,serial=ds=nocloud;s=http://${SLIRP_HOST_ADDR}:${seed.port}/`,
    ]
    await ctx.fs.rm(p.qmpSocket, { recursive: true, force: true })
    const launched = await ctx.exec(argv[0], argv.slice(1), { env: artifacts.qemu.env, timeoutMs: QEMU_LAUNCH_TIMEOUT_MS })
    if (launched.code !== 0) {
      return failed(`QEMU did not start: ${(launched.stderr || launched.stdout).trim()}`, retry())
    }
    /** @type {RunState} */
    const runState = { sshPort, accel, forwards: [] }
    await ctx.fs.writeFile(p.runState, `${JSON.stringify(runState)}\n`, { mode: 0o600 })
    const budget = { login: READY_ATTEMPTS.login[accel], docker: READY_ATTEMPTS[firstBoot ? 'firstBoot' : 'boot'][accel] }
    const ready = await waitForDocker(ctx, p, sshPort, budget)
    if (ready.kind !== 'ready') {
      const tail = await logTail(ctx, p.serialLog)
      await stopVm(ctx)
      return failed(`${notReadyText(ready)}. Serial log ${p.serialLog}:\n${tail}`, retry())
    }
  } finally {
    await seed.close()
  }
  if (firstBoot) {
    await ctx.fs.writeFile(p.provisioned, `${JSON.stringify({ instanceId: instance.instanceId })}\n`, { mode: 0o600 })
  }
  return finishStart(ctx, p, sshPort)
}

/** @returns {Promise<StartResult>} */
async function attach(ctx, p, opts) {
  const runState = await readRunState(ctx, p)
  if (runState === null) return failed(`The Kovo VM is running but ${p.runState} is missing.`, stopFirst())
  opts.onProgress('Resyncing the Kovo VM clock.')
  const sync = await ssh(ctx, p, runState.sshPort, ['chronyc -a makestep'])
  if (sync.code !== 0) {
    ctx.log(`kovo vm: clock resync failed: ${(sync.stderr || sync.stdout).trim()}`)
    opts.onProgress('The VM clock could not be resynced; chrony will correct it gradually.')
  }
  const attempts = READY_ATTEMPTS.attach[runState.accel]
  const ready = await waitForDocker(ctx, p, runState.sshPort, { login: attempts, docker: attempts })
  if (ready.kind !== 'ready') return failed(`The running Kovo VM is unhealthy: ${notReadyText(ready)}`, stopFirst())
  return finishStart(ctx, p, runState.sshPort)
}

/**
 * Ensure the Docker socket forward is up and the guest kernel lets Chromium's sandbox start (the scoped AppArmor
 * profile, a no-op on a kernel without the userns restriction; `chromium-userns.mjs`), then report the running VM.
 */
async function finishStart(ctx, p, sshPort) {
  const forward = await ensureDockerForward(ctx, p, sshPort)
  if (forward.kind === 'failed') return failed(forward.reason, retry())
  const userns = readUsernsRepair(await ssh(ctx, p, sshPort, [usernsRepairCommand()]))
  if (userns.kind === 'failed') return failed(`Kovo could not allow Chromium's sandbox in its VM: ${userns.reason}`, retry())
  const pid = await livePid(ctx, p)
  if (pid === null) return failed('The Kovo VM exited right after boot.', retry())
  return { kind: 'running', dockerHost: `unix://${p.dockerSocket}`, qmpSocket: p.qmpSocket, pid }
}

/**
 * @param {VmCtx} ctx
 * @returns {Promise<VmStatus>}
 */
export async function vmStatus(ctx) {
  const p = vmPaths(ctx.homedir)
  if (!(await exists(ctx, p.disk))) return { kind: 'absent' }
  const pid = await livePid(ctx, p)
  if (pid === null) return { kind: 'stopped' }
  const reply = await withQmp(ctx, p, session => session.execute('query-status'))
  if (reply.kind === 'error') return { kind: 'degraded', pid, reason: `QMP is unreachable: ${reply.reason}` }
  const state = /** @type {any} */ (reply.value)?.status
  if (state !== 'running') return { kind: 'degraded', pid, reason: `the VM is ${state ?? 'in an unknown state'}` }
  return { kind: 'running', dockerHost: `unix://${p.dockerSocket}`, qmpSocket: p.qmpSocket, pid }
}

/**
 * Forward host 127.0.0.1:hostPort to guestPort live via QMP. Idempotent for an identical mapping; a host port
 * already mapped elsewhere is re-pointed.
 * @param {VmCtx} ctx
 * @param {Forward} forward
 * @returns {Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>}
 */
export async function forwardPort(ctx, { hostPort, guestPort }) {
  for (const port of [hostPort, guestPort]) {
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return { kind: 'failed', reason: `invalid port ${port}` }
  }
  const p = vmPaths(ctx.homedir)
  const status = await vmStatus(ctx)
  if (status.kind !== 'running') return { kind: 'failed', reason: `the Kovo VM is not running (${status.kind})` }
  const runState = await readRunState(ctx, p)
  if (runState === null) return { kind: 'failed', reason: `${p.runState} is missing` }
  const existing = runState.forwards.find(f => f.hostPort === hostPort)
  if (existing?.guestPort === guestPort) return { kind: 'ok' }
  const reply = await withQmp(ctx, p, async session => {
    if (existing) {
      const removed = await humanMonitorCommand(session, `hostfwd_remove ${GUEST_NET_ID} tcp:127.0.0.1:${hostPort}`)
      if (removed.kind === 'error') return removed
    }
    return humanMonitorCommand(session, `hostfwd_add ${GUEST_NET_ID} tcp:127.0.0.1:${hostPort}-:${guestPort}`)
  })
  if (reply.kind === 'error') return { kind: 'failed', reason: `port forward ${hostPort}->${guestPort}: ${reply.reason}` }
  const forwards = [...runState.forwards.filter(f => f.hostPort !== hostPort), { hostPort, guestPort }]
  await ctx.fs.writeFile(p.runState, `${JSON.stringify({ ...runState, forwards })}\n`, { mode: 0o600 })
  return { kind: 'ok' }
}

/**
 * Stop the VM: drop the Docker forward, ACPI powerdown via QMP, then SIGKILL after the grace period.
 * @param {VmCtx} ctx
 * @returns {Promise<StopResult>}
 */
export async function stopVm(ctx) {
  const p = vmPaths(ctx.homedir)
  await stopDockerForward(ctx, p)
  const pid = await livePid(ctx, p)
  /** @type {'powerdown' | 'killed' | 'not_running'} */
  let how = 'not_running'
  if (pid !== null) {
    const reply = await withQmp(ctx, p, session => session.execute('system_powerdown'))
    if (reply.kind === 'error') ctx.log(`kovo vm: system_powerdown failed: ${reply.reason}`)
    else if (await waitForExit(ctx, p, POWERDOWN_POLLS)) how = 'powerdown'
    if (how !== 'powerdown') {
      await ctx.exec('kill', ['-KILL', String(pid)], { timeoutMs: SSH_TIMEOUT_MS })
      if (!(await waitForExit(ctx, p, KILL_POLLS))) {
        return { kind: 'failed', reason: `the Kovo VM process ${pid} did not exit after SIGKILL` }
      }
      how = 'killed'
    }
  }
  for (const file of runFiles(p)) await ctx.fs.rm(file, { recursive: true, force: true })
  return { kind: 'stopped', how }
}

/**
 * Stop the VM and delete only Kovo's VM files (`~/.kovo/vm`) and the run sockets / state it created.
 * @param {VmCtx} ctx
 * @returns {Promise<{ kind: 'removed', removed: string[] } | { kind: 'failed', reason: string }>}
 */
export async function removeVm(ctx) {
  const stopped = await stopVm(ctx)
  if (stopped.kind === 'failed') return stopped
  const p = vmPaths(ctx.homedir)
  await ctx.fs.rm(p.vm, { recursive: true, force: true })
  return { kind: 'removed', removed: [p.vm, ...runFiles(p)] }
}

/**
 * Machine type and boot firmware of each `qemu-system-<arch>`. `q35` loads SeaBIOS from the `-L` directory by itself.
 * `virt` has no default firmware: `-bios` names the UEFI image its own Alpine package puts in that directory.
 * @param {VmArch} arch
 */
function machineArgs(arch) {
  switch (arch) {
    case 'x86_64':
      return ['-machine', 'q35']
    case 'aarch64':
      return ['-machine', 'virt', '-bios', 'edk2-aarch64-code.fd']
    default:
      return assertNever(arch)
  }
}

/** QEMU command-line arguments after the launcher prefix. */
export function qemuArgs(p, { arch, accel, cpus, memoryMb, sshPort, firmware }) {
  return [
    '-name', 'kovo',
    ...machineArgs(arch),
    '-accel', accel === 'kvm' ? 'kvm' : 'tcg,thread=multi',
    '-cpu', accel === 'kvm' ? 'host' : 'max',
    '-smp', String(cpus),
    '-m', String(memoryMb),
    // `firmware` is QEMU's data directory (SeaBIOS, UEFI, option ROMs): `-L` searches it, `-bios` takes a file in it.
    '-L', firmware,
    '-drive', `if=virtio,file=${optValue(p.disk)},format=qcow2,discard=unmap,detect-zeroes=unmap`,
    '-netdev', `user,id=${GUEST_NET_ID},hostfwd=tcp:127.0.0.1:${sshPort}-:22`,
    '-device', `virtio-net-pci,netdev=${GUEST_NET_ID}`,
    '-device', 'virtio-balloon-pci,free-page-reporting=on',
    '-device', 'virtio-rng-pci',
    '-qmp', `unix:${optValue(p.qmpSocket)},server=on,wait=off`,
    '-chardev', `file,id=serial0,path=${optValue(p.serialLog)},append=on`,
    '-serial', 'chardev:serial0',
    '-pidfile', p.pidfile,
    '-display', 'none',
    '-daemonize',
  ]
}

/**
 * NoCloud seed routes, served on every boot. Public data only (the routes are reachable from host loopback while the
 * VM boots): the guest's root authorized key, packages and service setup. JSON is valid YAML, so no YAML emitter is
 * needed. The image ships root locked (`root:!*`, which OpenSSH refuses even with a key) and `AllowTcpForwarding no`;
 * `bootcmd` (every boot, before sshd starts) unlocks root's key login so no failed login ever trips sshd's per-source
 * penalties, and the drop-in permits the local `-L` Docker-socket forward. Docker needs the OpenRC `cgroups` service.
 * @param {{ instanceId: string, publicKey: string }} input
 * @returns {Record<string, string>}
 */
export function cloudInitSeed({ instanceId, publicKey }) {
  const userData = {
    disable_root: false,
    ssh_pwauth: false,
    // `root:!*` -> `root:*`: still no password, but no longer "locked" for key logins.
    bootcmd: [['sed', '-i', 's/^root:!/root:/', '/etc/shadow']],
    package_update: true,
    packages: ['docker', 'docker-cli-compose', 'chrony'],
    write_files: [
      { path: '/root/.ssh/authorized_keys', permissions: '0600', content: `${publicKey}\n` },
      // First match wins and sshd_config includes sshd_config.d before its own `AllowTcpForwarding no`.
      {
        path: '/etc/ssh/sshd_config.d/10-kovo.conf',
        permissions: '0644',
        content: 'AllowTcpForwarding local\nAllowStreamLocalForwarding local\n',
      },
      // Step the clock on any large offset (the guest sleeps through host suspends).
      { path: '/etc/chrony/chrony.conf', append: true, content: 'makestep 1 -1\n' },
      // Disk grows until the guest trims; the drive passes discards through.
      { path: '/etc/periodic/daily/kovo-fstrim', permissions: '0755', content: '#!/bin/sh\nfstrim -a\n' },
    ],
    runcmd: [
      ['rc-update', 'add', 'cgroups', 'boot'],
      ['rc-update', 'add', 'docker', 'default'],
      ['rc-update', 'add', 'chronyd', 'default'],
      ['rc-update', 'add', 'acpid', 'default'],
      ['rc-service', 'chronyd', 'restart'],
      ['rc-service', 'acpid', 'start'],
      ['rc-service', 'cgroups', 'start'],
      ['rc-service', 'docker', 'start'],
      ['rc-service', 'sshd', 'restart'],
    ],
  }
  return {
    '/meta-data': `${JSON.stringify({ 'instance-id': instanceId, 'local-hostname': 'kovo' })}\n`,
    '/user-data': `#cloud-config\n${JSON.stringify(userData, null, 2)}\n`,
    '/vendor-data': '',
  }
}

/**
 * An unencrypted ed25519 keypair in OpenSSH formats (`openssh-key-v1` private key, `ssh-ed25519` public line).
 * @param {string} comment
 */
export function generateSshKeypair(comment) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const pub = Buffer.from(/** @type {string} */ (publicKey.export({ format: 'jwk' }).x), 'base64url')
  const seed = Buffer.from(/** @type {string} */ (privateKey.export({ format: 'jwk' }).d), 'base64url')
  const type = Buffer.from('ssh-ed25519')
  const pubBlob = Buffer.concat([sshString(type), sshString(pub)])
  const check = randomBytes(4)
  const section = Buffer.concat([
    check,
    check,
    sshString(type),
    sshString(pub),
    sshString(Buffer.concat([seed, pub])),
    sshString(Buffer.from(comment)),
  ])
  const padding = Buffer.from(Array.from({ length: (8 - (section.length % 8)) % 8 }, (_, i) => i + 1))
  const none = sshString(Buffer.from('none'))
  const body = Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    none,
    none,
    sshString(Buffer.alloc(0)),
    uint32(1),
    sshString(pubBlob),
    sshString(Buffer.concat([section, padding])),
  ])
  const b64 = body.toString('base64')
  const lines = Array.from({ length: Math.ceil(b64.length / 70) }, (_, i) => b64.slice(i * 70, i * 70 + 70))
  return {
    privateKey: `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`,
    publicKey: `ssh-ed25519 ${pubBlob.toString('base64')} ${comment}`,
  }
}

/**
 * Real socket ports for `VmCtx.net` (the CLI glue spreads this into the runtime context).
 * @returns {VmNet}
 */
export function nodeVmNet() {
  return {
    connectUnix: path =>
      new Promise((resolve, reject) => {
        const socket = createConnection(path)
        socket.once('connect', () => resolve(socket))
        socket.once('error', reject)
      }),
    serveHttp: routes =>
      new Promise((resolve, reject) => {
        const server = createHttpServer((req, res) => {
          const body = req.method === 'GET' && req.url !== undefined ? routes[req.url] : undefined
          res.writeHead(body === undefined ? 404 : 200, { 'content-type': 'text/plain' })
          res.end(body ?? '')
        })
        server.once('error', reject)
        server.listen(0, '127.0.0.1', () => {
          const port = /** @type {import('node:net').AddressInfo} */ (server.address()).port
          const close = () =>
            new Promise(done => {
              server.closeAllConnections()
              server.close(() => done(undefined))
            })
          resolve({ port, close })
        })
      }),
    freeLoopbackPort: () =>
      new Promise((resolve, reject) => {
        const server = createNetServer()
        server.once('error', reject)
        server.listen(0, '127.0.0.1', () => {
          const port = /** @type {import('node:net').AddressInfo} */ (server.address()).port
          server.close(() => resolve(port))
        })
      }),
  }
}

// ---- internals ----

function failed(reason, remediation) {
  return /** @type {const} */ ({ kind: 'failed', reason, remediation })
}

function retry() {
  return [{ title: 'Retry setup (it resumes at the sandbox step)', command: RESUME_COMMAND }]
}

function stopFirst() {
  return [{ title: 'Re-run setup; Kovo restarts its VM if it stays unhealthy', command: RESUME_COMMAND }]
}

/** QEMU option values double every comma. */
function optValue(value) {
  return value.replaceAll(',', ',,')
}

function sshString(buf) {
  return Buffer.concat([uint32(buf.length), buf])
}

function uint32(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n)
  return b
}

async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

async function readOrNull(ctx, path) {
  try {
    return await ctx.fs.readFile(path, 'utf8')
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    throw error
  }
}

/** @returns {Promise<RunState | null>} */
async function readRunState(ctx, p) {
  const text = await readOrNull(ctx, p.runState)
  return text === null ? null : JSON.parse(text)
}

/** The QEMU pid from the pidfile, only while that process is alive AND is Kovo's VM (its argv names our disk). */
async function livePid(ctx, p) {
  const text = (await readOrNull(ctx, p.pidfile))?.trim()
  if (!text || !/^\d+$/.test(text)) return null
  const cmdline = await readOrNull(ctx, `/proc/${text}/cmdline`)
  return cmdline !== null && cmdline.includes(optValue(p.disk)) ? Number(text) : null
}

async function waitForExit(ctx, p, polls) {
  for (let i = 0; i < polls; i++) {
    if ((await livePid(ctx, p)) === null) return true
    await ctx.sleep(POWERDOWN_POLL_MS)
  }
  return (await livePid(ctx, p)) === null
}

/**
 * @param {(session: import('./qmp.mjs').QmpSession) => Promise<import('./qmp.mjs').QmpReply>} fn
 * @returns {Promise<import('./qmp.mjs').QmpReply>}
 */
async function withQmp(ctx, p, fn) {
  let stream
  try {
    stream = await ctx.net.connectUnix(p.qmpSocket)
  } catch (error) {
    return { kind: 'error', reason: `cannot connect to ${p.qmpSocket}: ${error?.message ?? error}` }
  }
  const opened = await openQmpSession(stream)
  if (opened.kind === 'error') return opened
  try {
    return await fn(opened.session)
  } finally {
    opened.session.close()
  }
}

/** Keypair under `~/.kovo/vm`, generated once; returns the public line. */
async function ensureKeypair(ctx, p) {
  const existing = await readOrNull(ctx, p.sshPub)
  if (existing !== null && (await exists(ctx, p.sshKey))) return existing.trim()
  const keys = generateSshKeypair('kovo-vm')
  await ctx.fs.writeFile(p.sshKey, keys.privateKey, { mode: 0o600 })
  await ctx.fs.chmod(p.sshKey, 0o600)
  await ctx.fs.writeFile(p.sshPub, `${keys.publicKey}\n`, { mode: 0o644 })
  return keys.publicKey
}

/** Fresh instance: a new overlay disk, instance id and host-key pin (a half-provisioned disk is discarded). */
async function createDisk(ctx, p, artifacts, diskGb) {
  for (const file of [p.disk, p.knownHosts, p.instance]) await ctx.fs.rm(file, { recursive: true, force: true })
  const [cmd, ...prefix] = artifacts.qemuImg.argv
  const created = await ctx.exec(
    cmd,
    [...prefix, 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', artifacts.baseImage, p.disk, `${diskGb}G`],
    { env: artifacts.qemuImg.env, timeoutMs: QEMU_IMG_TIMEOUT_MS },
  )
  if (created.code !== 0) {
    return failed(`qemu-img could not create the VM disk: ${(created.stderr || created.stdout).trim()}`, retry())
  }
  const instance = { instanceId: `kovo-${randomUUID()}`, baseImage: artifacts.baseImage, diskGb }
  await ctx.fs.writeFile(p.instance, `${JSON.stringify(instance)}\n`, { mode: 0o600 })
  return { kind: 'created' }
}

/** Options shared by every ssh call: Kovo's key and pinned host key only, never the user's ssh config. */
function sshOptions(p, sshPort) {
  return [
    '-F', '/dev/null',
    '-i', p.sshKey,
    '-p', String(sshPort),
    '-o', 'IdentitiesOnly=yes',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=5',
    '-o', `UserKnownHostsFile=${p.knownHosts}`,
    // The first connection pins the guest's host key; the port is bound by our QEMU, so no one else can answer it.
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', `HostKeyAlias=${SSH_HOST_ALIAS}`,
    // INFO, ssh's default: "Connection closed by ..." (an sshd refusing or dropping us) is logged at INFO only.
    '-o', 'LogLevel=INFO',
  ]
}

function ssh(ctx, p, sshPort, remote) {
  return ctx.exec('ssh', [...sshOptions(p, sshPort), `${GUEST_USER}@127.0.0.1`, ...remote], { timeoutMs: SSH_TIMEOUT_MS })
}

/**
 * @typedef {{ kind: 'ready' }
 *   | { kind: 'died', reason: string }
 *   | { kind: 'no_login' | 'no_docker', attempts: number, reason: string }} Readiness
 */

/**
 * Wait for Kovo's ssh login (`login` attempts), then for Docker (`docker` attempts). `reason` is the last failed
 * command's exit code and output; it is never empty.
 * @param {{ login: number, docker: number }} budget
 * @returns {Promise<Readiness>}
 */
async function waitForDocker(ctx, p, sshPort, budget) {
  let reason = 'no ssh attempt yet'
  for (const [phase, remote, attempts] of /** @type {const} */ ([
    ['no_login', LOGIN_CHECK, budget.login],
    ['no_docker', READY_CHECK, budget.docker],
  ])) {
    let passed = false
    for (let i = 0; i < attempts && !passed; i++) {
      if ((await livePid(ctx, p)) === null) return { kind: 'died', reason }
      const r = await ssh(ctx, p, sshPort, [remote])
      passed = r.code === 0
      if (!passed) {
        reason = commandFailure(r)
        await ctx.sleep(READY_POLL_MS)
      }
    }
    if (!passed) return { kind: phase, attempts, reason }
  }
  return { kind: 'ready' }
}

/** @param {ExecResult} r */
function commandFailure(r) {
  const output = (r.stderr || r.stdout).trim()
  return output ? `exit ${r.code}: ${output}` : `exit ${r.code} with no output`
}

/** @param {Exclude<Readiness, { kind: 'ready' }>} ready */
function notReadyText(ready) {
  switch (ready.kind) {
    case 'died':
      return `The Kovo VM exited during boot (last ssh error: ${ready.reason})`
    case 'no_login':
      return `The Kovo VM did not accept Kovo's ssh login after ${ready.attempts} attempts (last ssh error: ${ready.reason})`
    case 'no_docker':
      return `Docker in the Kovo VM did not come up after ${ready.attempts} attempts (last error: ${ready.reason})`
    default:
      return assertNever(ready)
  }
}

/** @param {never} value @returns {never} */
function assertNever(value) {
  throw new Error(`unhandled value: ${JSON.stringify(value)}`)
}

/** The ssh ControlMaster carrying `~/.kovo/run/docker.sock` -> guest Docker socket (mode 0600). */
async function ensureDockerForward(ctx, p, sshPort) {
  const dest = `${GUEST_USER}@127.0.0.1`
  const check = await ctx.exec('ssh', ['-S', p.sshControl, '-O', 'check', dest], { timeoutMs: SSH_TIMEOUT_MS })
  if (check.code === 0 && (await exists(ctx, p.dockerSocket))) return { kind: 'ok' }
  await stopDockerForward(ctx, p)
  // `-f` forks after the forward is listening; stdio goes to /dev/null + a log so the awaited exec can return.
  const started = await ctx.exec(
    'sh',
    [
      '-c',
      'exec "$@" </dev/null >/dev/null 2>>"$KOVO_VM_SSH_LOG"',
      'sh',
      'ssh',
      ...sshOptions(p, sshPort),
      '-f', '-N', '-M',
      '-S', p.sshControl,
      '-o', 'ExitOnForwardFailure=yes',
      '-o', 'StreamLocalBindUnlink=yes',
      '-o', 'StreamLocalBindMask=0177',
      '-L', `${p.dockerSocket}:${GUEST_DOCKER_SOCKET}`,
      dest,
    ],
    { env: { KOVO_VM_SSH_LOG: p.sshLog }, timeoutMs: SSH_TIMEOUT_MS },
  )
  if (started.code !== 0) {
    return { kind: 'failed', reason: `the Docker socket forward did not start (see ${p.sshLog})` }
  }
  await ctx.fs.chmod(p.dockerSocket, 0o600)
  return { kind: 'ok' }
}

async function stopDockerForward(ctx, p) {
  if (await exists(ctx, p.sshControl)) {
    const exit = await ctx.exec('ssh', ['-S', p.sshControl, '-O', 'exit', `${GUEST_USER}@127.0.0.1`], {
      timeoutMs: SSH_TIMEOUT_MS,
    })
    if (exit.code !== 0) ctx.log(`kovo vm: ssh -O exit: ${exit.stderr.trim()}`)
  }
  for (const file of [p.sshControl, p.dockerSocket]) await ctx.fs.rm(file, { recursive: true, force: true })
}

async function logTail(ctx, path) {
  const text = await readOrNull(ctx, path)
  return text === null ? '(no serial log)' : text.trimEnd().split('\n').slice(-LOG_TAIL_LINES).join('\n')
}
