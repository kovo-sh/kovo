// Linux Kovo VM lifecycle: a small Alpine guest with Docker inside, run by an unprivileged QEMU (artifacts from
// `vm-artifacts.mjs`) with user-mode networking. QEMU daemonizes itself (`-daemonize` + pidfile), so every process
// effect is a plain awaited `ctx.exec`; the running process then moves out of the login session
// (`linux-vm-session.mjs`), and shuts down in order with the computer (`linux-vm-shutdown.mjs`). The guest's Docker socket
// reaches the host only as a 0600 unix socket (`~/.kovo/run/docker.sock`) through an `ssh -L` ControlMaster with a
// Kovo-generated key; Docker is never exposed on host TCP and every QEMU port forward binds 127.0.0.1. Every boot serves the
// cloud-init NoCloud seed over loopback HTTP (slirp maps the guest's 10.0.2.2 to host loopback): the first boot provisions
// from it, and later boots find their datasource at once instead of probing cloud metadata services until sshd's window is
// gone. The seed is public data.
// Every process / file / socket effect goes through the injected `ctx`, so tests fake all of it.
// The siblings hold the parts: `linux-vm-qemu.mjs` (command line, seed, process), `linux-vm-ssh.mjs` (key, commands in the
// guest), `linux-vm-docker.mjs` (its Docker and the forward), `linux-vm-disk.mjs` (disk and records).
import { createServer as createHttpServer } from 'node:http'
import { createConnection, createServer as createNetServer } from 'node:net'
import { join } from 'node:path'
import { isQuestion } from '../util.mjs'
import { readUsernsRepair, usernsRepairCommand } from './chromium-userns.mjs'
import { guestWallCommand } from './lab-wall.mjs'
import { commandLineOrNull, listDir } from './linux-host.mjs'
import { probeKvm } from './linux-kvm.mjs'
import {
  checkDisk, createDisk, exists, findDisk, isFirstStartOpen, newInstance, readOrNull, recordProvisioned, setDiskAside,
  startTurn,
} from './linux-vm-disk.mjs'
import { ensureDockerForward, notReadyText, socketAnswers, stopDockerForward, waitForDocker } from './linux-vm-docker.mjs'
import { assertNever, cloudInitSeed, GUEST_NET_ID, livePid, namesDisk, qemuArgs } from './linux-vm-qemu.mjs'
import { ENDS_AT_LOGOUT, outliveLogin } from './linux-vm-session.mjs'
import { guestLabs, guestLabsCommand, guestStopLine, powerOffFirst } from './linux-vm-shutdown.mjs'
import { commandFailure, ensureKeypair, ssh, SSH_TIMEOUT_MS } from './linux-vm-ssh.mjs'
import { readRunState, runStateTurn, saveRunState } from './linux-vm-run-state.mjs'
import { humanMonitorCommand, openQmpSession } from './qmp.mjs'
import { loggedLines } from './serial-log.mjs'
import { holdRestart, NOT_RESTARTED, restarted } from './sick-vm.mjs'
import { sayChanges, turnLine } from './stop-wait.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env?: Record<string, string | undefined>, timeoutMs?: number, reply?: (line: string) => string | null }} ExecOptions
 * @typedef {{
 *   readFile(path: string, enc: 'utf8'): Promise<string>,
 *   readlink(path: string): Promise<string>,
 *   writeFile(path: string, data: string, opts?: { mode?: number, flush?: boolean }): Promise<void>,
 *   rename(from: string, to: string): Promise<void>,
 *   link(from: string, to: string): Promise<void>,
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
 *   env: Record<string, string | undefined>,
 *   sleep(ms: number): Promise<void>,
 *   interruptedScans(): Promise<import('./linux.mjs').ScanUse>,
 *   serverReachesDocker(): Promise<boolean | null>,
 *   beforeRestart(): Promise<() => void>,
 *   now(): number,
 *   log(line: string): void,
 *   notice(event: import('./linux.mjs').RuntimeNotice): void,
 * }} VmCtx `now`: the wall clock; `interruptedScans`: the scans that a stop of the VM interrupts, asked without its engine;
 *   `serverReachesDocker`: the Kovo server, which runs in the VM, says whether Docker answers it; `beforeRestart`: before
 *   a VM that is on stops and starts again. It throws when the user has to answer something first,
 *   and answers what to call when the VM did not stop
 * @typedef {{ argv: string[], env: Record<string, string> }} Launcher
 * @typedef {import('./vm-artifacts.mjs').VmArch} VmArch
 * @typedef {{ kind: 'ready', arch: VmArch, qemu: Launcher, qemuImg: Launcher, baseImage: string,
 *   firmware: string }} VmArtifacts
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ cpus: number, memoryMb: number, diskGb: number, onProgress: (message: string) => void, onlyExisting?: true }}
 *   StartOptions `onlyExisting`: start the disk that is there, and never make a new one
 * @typedef {'kvm' | 'tcg'} Accel
 * @typedef {{ hostPort: number, guestPort: number }} Forward
 * @typedef {{ sshPort: number, accel: Accel, forwards: Forward[] }} RunState
 * @typedef {{ kind: 'ok' } | { kind: 'taken', reason: string } | { kind: 'failed', reason: string }} ForwardResult `taken`: another
 *   program of this computer has the port, or another rule of Kovo's; `failed`: nothing says that
 * @typedef {{ kind: 'running', dockerHost: string, qmpSocket: string, pid: number }} Running
 * @typedef {(Running & { session: import('./linux-vm-session.mjs').VmSession, restart: import('./sick-vm.mjs').Restart })
 *   | { kind: 'failed', reason: string, remediation: Remediation[] }} StartResult
 * @typedef {Running | { kind: 'degraded', pid: number, reason: string } | { kind: 'stopped' } | { kind: 'absent' }}
 *   VmStatus
 * @typedef {{ kind: 'stopped', how: 'powerdown' | 'killed' | 'not_running' } | { kind: 'failed', reason: string }}
 *   StopResult
 */

export { cloudInitSeed, GUEST_NET_ID, livePid, qemuArgs } from './linux-vm-qemu.mjs'
export { generateSshKeypair } from './linux-vm-ssh.mjs'

export const RESUME_COMMAND = 'kovo setup --json'
/** slirp's fixed host address as seen from inside the guest. */
export const SLIRP_HOST_ADDR = '10.0.2.2'

/**
 * Poll budgets (attempts x `READY_POLL_MS` of `linux-vm-docker.mjs`). `login` bounds the wait for Kovo's ssh login on every
 * boot (sshd starts before the first boot installs packages), so a guest whose sshd refuses fails in minutes, not after the
 * Docker budget. The rest bound the wait for Docker once logged in: first boot installs packages; TCG is ~12x slower than KVM.
 */
const READY_ATTEMPTS = Object.freeze({
  login: Object.freeze({ kvm: 60, tcg: 300 }),
  firstBoot: Object.freeze({ kvm: 300, tcg: 900 }),
  boot: Object.freeze({ kvm: 90, tcg: 300 }),
  attach: Object.freeze({ kvm: 15, tcg: 30 }),
})
const QEMU_LAUNCH_TIMEOUT_MS = 60_000
/** How long QEMU has to end once the guest has no lab left to stop, or never answered. */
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
    /** The process of the QEMU whose guest took the order to power off (`linux-vm-shutdown.mjs`). */
    askedOff: join(run, 'vm-asked-off'),
    logs,
    serialLog: join(logs, 'vm.log'),
    sshLog: join(logs, 'vm-ssh.log'),
  }
}

/** Run-directory files a booted VM creates; `stopVm` / `removeVm` delete exactly these. */
function runFiles(p) {
  return [p.qmpSocket, p.pidfile, p.runState, p.sshControl, p.dockerSocket, p.askedOff]
}

/**
 * Start (or attach to) the Kovo VM and forward its Docker socket. The first start creates a qcow2 overlay on the
 * base image and provisions the guest; later starts reuse the disk, also when the files that say it is provisioned are
 * gone (`linux-vm-disk.mjs`). An already-running VM gets its clock resynced (it may have slept through a host suspend)
 * and its Docker forward re-established; one that stays sick is restarted ({@link restartSick}).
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
    for (const dir of [p.vm, p.run, p.logs]) await ctx.fs.mkdir(dir, { recursive: true, mode: 0o700 })
    const endTurn = await vmTurn(ctx, p)
    try {
      return await startInTurn(ctx, p, artifacts, opts)
    } finally {
      endTurn()
    }
  } catch (error) {
    // A question for the user, which the command asks.
    if (isQuestion(error)) throw error
    return failed(`Kovo VM start failed: ${error?.message ?? error}`, retry())
  }
}

/** {@link startTurn}, also for a stop. The user hears which command has the turn, and what that waits for. */
function vmTurn(ctx, p) {
  const tell = sayChanges(ctx)
  return startTurn(ctx, p, async owner => {
    if (owner.pid === process.pid) return
    const pid = await livePid(ctx, p)
    const labs = pid === null ? null : await guestLabs(ctx, p, await sshPortOf(ctx, p))
    const stop = labs?.kind === 'stopping' ? guestStopLine(labs, /** @type {number} */ (pid), ctx.now()) : null
    tell(await turnLine(/** @type {any} */ (ctx), owner, "Kovo's VM", stop, ctx.now()))
  })
}

/** @returns {Promise<StartResult>} */
async function startInTurn(ctx, p, artifacts, opts) {
  const found = await vmStatus(ctx)
  if (found.kind === 'running' && (await guestLabs(ctx, p, await sshPortOf(ctx, p))).kind === 'stopping') {
    // The command that told it to shut down was interrupted, or somebody else did: starting the labs again now would cut that off.
    await ctx.beforeRestart()
    const ended = await stopInTurn(ctx, p)
    if (ended.kind === 'failed') return failed(ended.reason, retry())
  }
  const status = await vmStatus(ctx)
  const disk = await findDisk(ctx, p)
  if (status.kind === 'degraded') return restartSick(ctx, p, artifacts, opts, disk, status.reason)
  if (status.kind === 'running' && disk.kind === 'recorded') {
    const attached = await attach(ctx, p, opts)
    return attached.kind === 'sick' ? restartSick(ctx, p, artifacts, opts, disk, attached.reason) : attached
  }
  if (status.kind === 'running') {
    const why = 'Kovo has no record that its first start was completed'
    const held = await heldByScan(ctx, p, why, await ctx.interruptedScans())
    if (held !== null) return held
    await ctx.beforeRestart()
    opts.onProgress('Restarting an unfinished VM.')
    const stopped = await stopInTurn(ctx, p)
    if (stopped.kind === 'failed') return failed(stopped.reason, retry())
  }
  return boot(ctx, p, artifacts, opts, disk)
}

/** @param {import('./linux.mjs').ScanUse} scans @returns {Promise<StartResult | null>} null: the VM may stop ({@link holdRestart}) */
async function heldByScan(ctx, p, why, scans) {
  const said = await ctx.serverReachesDocker()
  const dockerAnswers = said === true || (await socketAnswers(ctx, p)) || said
  const hold = holdRestart({ why, dockerAnswers, scans })
  return hold === null ? null : failed(hold.reason, [hold.remediation])
}

/**
 * The VM runs, but Kovo cannot use it, and waiting did not help: shut it down and start it again, once. When that does not help
 * either, {@link boot} has stopped it, so the next command starts it afresh. Not while Docker in it answers and a scan may run.
 * @param {import('./linux-vm-disk.mjs').VmDisk} disk @param {string} why @returns {Promise<StartResult>}
 */
async function restartSick(ctx, p, artifacts, opts, disk, why) {
  const scans = await ctx.interruptedScans()
  const held = await heldByScan(ctx, p, why, scans)
  if (held !== null) return held
  await ctx.beforeRestart()
  opts.onProgress(`Restarting the Kovo VM (${why}).`)
  const stopped = await stopInTurn(ctx, p)
  if (stopped.kind === 'failed') {
    return failed(`Kovo's VM runs but does not work (${why}), and Kovo could not stop it: ${stopped.reason}.`, [
      { title: 'Restart this computer, then run setup again', command: RESUME_COMMAND },
    ])
  }
  const restart = restarted(ctx.homedir, { why, killed: stopped.how === 'killed', scans })
  const again = await boot(ctx, p, artifacts, opts, disk)
  if (again.kind === 'failed') return failed(`${restart.notice} The VM still does not work: ${again.reason}`, again.remediation)
  return { ...again, restart }
}

/**
 * The instance to boot: the recorded one, a new disk's, or a new one for a disk without its record.
 * @param {import('./linux-vm-disk.mjs').VmDisk} disk
 * @returns {Promise<{ kind: 'ok', instance: import('./linux-vm-disk.mjs').Instance } | { kind: 'failed', reason: string }>}
 */
async function instanceFor(ctx, p, artifacts, opts, disk) {
  switch (disk.kind) {
    case 'recorded':
      return { kind: 'ok', instance: disk.instance }
    case 'none': {
      // It was there before this start's turn came: another command set it aside, and its user has to hear that first.
      if (opts.onlyExisting) {
        return { kind: 'failed', reason: "The disk of Kovo's VM is no longer in use. Run setup again to make a new one." }
      }
      opts.onProgress('Creating the Kovo VM disk.')
      const created = await createDisk(ctx, p, artifacts, opts.diskGb)
      return created.kind === 'failed' ? created : { kind: 'ok', instance: created.instance }
    }
    case 'unrecorded': {
      opts.onProgress('Checking the Kovo VM disk that is already there.')
      const checked = await checkDisk(ctx, p, artifacts)
      if (checked.kind !== 'ok') return { kind: 'failed', reason: checked.reason }
      return { kind: 'ok', instance: await newInstance(ctx, p, disk.instance ?? {}) }
    }
    default:
      return assertNever(disk)
  }
}

/** @param {import('./linux-vm-disk.mjs').VmDisk} disk @returns {Promise<StartResult>} */
async function boot(ctx, p, artifacts, opts, disk) {
  const publicKey = await ensureKeypair(ctx, p)
  const found = await instanceFor(ctx, p, artifacts, opts, disk)
  if (found.kind === 'failed') return failed(found.reason, retry())
  const { instance } = found
  const firstBoot = disk.kind !== 'recorded'
  const kvm = await probeKvm(ctx)
  /** @type {Accel} */
  const accel = kvm.kind === 'kvm' ? 'kvm' : 'tcg'
  if (kvm.kind === 'no_kvm') {
    opts.onProgress(`${kvm.reason} Falling back to SLOW software emulation (TCG, about 12x slower).`)
  }
  const sshPort = await ctx.net.freeLoopbackPort()
  let session = ENDS_AT_LOGOUT
  const seed = await ctx.net.serveHttp(cloudInitSeed({ instanceId: instance.instanceId, publicKey }))
  try {
    opts.onProgress(disk.kind === 'none' ? 'Booting and provisioning the Kovo VM (first boot).' : 'Booting the Kovo VM.')
    const { arch, firmware } = artifacts
    const argv = [
      ...artifacts.qemu.argv,
      ...qemuArgs(p, { arch, accel, cpus: opts.cpus, memoryMb: opts.memoryMb, sshPort, firmware }),
      '-smbios', `type=1,serial=ds=nocloud;s=http://${SLIRP_HOST_ADDR}:${seed.port}/`,
    ]
    // Also what an earlier VM that died was reached by: nobody may take that for the new one.
    await runStateTurn(ctx, p, async () => {
      for (const file of [p.qmpSocket, p.runState]) await ctx.fs.rm(file, { recursive: true, force: true })
    })
    const before = await readOrNull(ctx, p.serialLog)
    const launched = await ctx.exec(argv[0], argv.slice(1), { env: artifacts.qemu.env, timeoutMs: QEMU_LAUNCH_TIMEOUT_MS })
    if (launched.code !== 0) {
      // Its files can say that the disk is fine when it is not: only reading the disk tells, whatever stopped QEMU.
      const checked = await checkDisk(ctx, p, artifacts)
      if (checked.kind === 'kept') return failed(checked.reason, retry())
      return failed(`QEMU did not start: ${(launched.stderr || launched.stdout).trim()}`, retry())
    }
    /** @type {RunState} */
    const runState = { sshPort, accel, forwards: [] }
    await runStateTurn(ctx, p, () => saveRunState(ctx, p, runState))
    // At once: a first boot takes minutes, and a logout must not end it.
    session = await leaveSession(ctx, p, sshPort)
    const budget = { login: READY_ATTEMPTS.login[accel], docker: READY_ATTEMPTS[firstBoot ? 'firstBoot' : 'boot'][accel] }
    const ready = await waitForDocker(ctx, p, sshPort, budget)
    if (ready.kind !== 'ready') {
      const tail = loggedLines(((await readOrNull(ctx, p.serialLog)) ?? '').slice(before?.length ?? 0)).slice(-LOG_TAIL_LINES)
      const stopped = await stopInTurn(ctx, p)
      // Access to /dev/kvm can come with a login at this computer, and go with it.
      const slow = kvm.kind === 'no_kvm' ? ` It ran without KVM, about 12x slower. ${kvm.reason}` : ''
      const log = tail.length === 0
        ? `The serial log of this start has nothing more: ${p.serialLog}`
        : `Serial log ${p.serialLog}:\n${tail.join('\n')}`
      const why = `${notReadyText(ready)}.${slow} ${log}`
      // A disk with an unknown past that never lets Kovo in may hold data, and starting it again will not help. Any other
      // failure leaves the disk in place: it is new and empty, it is Kovo's (the login worked), or QEMU itself died.
      const unknown = disk.kind === 'unrecorded' && !instance.firstStart && ready.kind === 'no_login'
      if (unknown && stopped.kind === 'stopped') return failed((await setDiskAside(ctx, p, why)).reason, retry())
      return failed(why, retry())
    }
  } finally {
    await seed.close()
  }
  if (firstBoot) {
    // The guest's own writes first: the record must not outlive what it says through a power cut.
    const synced = await ssh(ctx, p, sshPort, ['sync'])
    if (synced.code !== 0) return failed(`The Kovo VM could not save its disk: ${commandFailure(synced)}`, retry())
    await recordProvisioned(ctx, p, instance)
  }
  return finishStart(ctx, p, sshPort, session)
}

/** @returns {Promise<StartResult | { kind: 'sick', reason: string }>} `sick`: Kovo cannot reach Docker in the VM that runs */
async function attach(ctx, p, opts) {
  const runState = await readRunState(ctx, p)
  if (runState === null) return { kind: 'sick', reason: `${p.runState}, which says how to reach it, is missing or damaged` }
  // Also a VM that an older Kovo started, without a restart.
  const session = await leaveSession(ctx, p, runState.sshPort)
  opts.onProgress('Resyncing the Kovo VM clock.')
  const sync = await ssh(ctx, p, runState.sshPort, ['chronyc -a makestep'])
  if (sync.code !== 0) {
    ctx.log(`kovo vm: clock resync failed: ${(sync.stderr || sync.stdout).trim()}`)
    opts.onProgress('The VM clock could not be resynced; chrony will correct it gradually.')
  }
  const attempts = READY_ATTEMPTS.attach[runState.accel]
  const ready = await waitForDocker(ctx, p, runState.sshPort, { login: attempts, docker: attempts })
  if (ready.kind !== 'ready') return { kind: 'sick', reason: notReadyText(ready) }
  return finishStart(ctx, p, runState.sshPort, session)
}

/**
 * Move the VM's process out of the login session, to the user's systemd, which then shuts it down in order.
 * @returns {Promise<import('./linux-vm-session.mjs').VmSession>}
 */
async function leaveSession(ctx, p, sshPort) {
  const pid = await livePid(ctx, p)
  // A VM that is gone already fails this start further on.
  if (pid === null) return ENDS_AT_LOGOUT
  const session = await outliveLogin(ctx, pid)
  if (session.kind === 'stays') await powerOffFirst(ctx, p, pid, sshPort)
  return session
}

/**
 * Close the guest to its containers (`lab-wall.mjs`), let it stop its labs in order and start those it stopped so
 * (`linux-vm-shutdown.mjs`), ensure the Docker socket forward is up and the guest kernel lets
 * Chromium's sandbox start (the scoped AppArmor profile, a no-op on a kernel without the userns restriction;
 * `chromium-userns.mjs`), then report the running VM. Nobody can start a container in a new VM before this ends.
 * @param {import('./linux-vm-session.mjs').VmSession} session
 */
async function finishStart(ctx, p, sshPort, session) {
  const wall = await ssh(ctx, p, sshPort, [guestWallCommand()])
  if (wall.code !== 0) return failed(`Kovo could not close its VM to the apps under test: ${commandFailure(wall)}`, retry())
  const labs = await ssh(ctx, p, sshPort, [guestLabsCommand()])
  // The VM works all the same: Docker in it then stops the labs itself, all at once.
  if (labs.code !== 0) ctx.log(`kovo vm: the guest's stop of the labs: ${commandFailure(labs)}`)
  const forward = await ensureDockerForward(ctx, p, sshPort)
  if (forward.kind === 'failed') return failed(forward.reason, retry())
  const userns = readUsernsRepair(await ssh(ctx, p, sshPort, [usernsRepairCommand()]))
  if (userns.kind === 'failed') return failed(`Kovo could not allow Chromium's sandbox in its VM: ${userns.reason}`, retry())
  const pid = await livePid(ctx, p)
  if (pid === null) return failed('The Kovo VM exited right after boot.', retry())
  return { kind: 'running', dockerHost: `unix://${p.dockerSocket}`, qmpSocket: p.qmpSocket, pid, session, restart: NOT_RESTARTED }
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
 * Is the VM off for certain? {@link livePid} also finds nothing when the pidfile is gone, so no process of this computer may name the disk.
 * `/proc` can hide processes, so nobody may answer on QEMU's socket either.
 * @param {{ fs: any, net: VmNet, homedir: string }} ctx @returns {Promise<boolean>} false: it runs, or that is not known
 */
export async function vmProvenOff(ctx) {
  const p = vmPaths(ctx.homedir)
  const pids = (await listDir(ctx, '/proc')).filter(name => /^\d+$/.test(name))
  // This very process is in every list.
  if (!pids.includes(String(process.pid))) return false
  const commands = await Promise.all(pids.map(pid => commandLineOrNull(ctx, pid)))
  if (commands.some(command => command !== null && namesDisk(p, command))) return false
  try {
    ;(await ctx.net.connectUnix(p.qmpSocket)).destroy()
    return false
  } catch (error) {
    return ['ENOENT', 'ECONNREFUSED'].includes(error?.code)
  }
}

/**
 * Can nothing of the user's be in the VM, by what Kovo has written down? Either there is no VM, or its first start has not ended.
 * @param {{ fs: any, net: VmNet, homedir: string }} ctx @returns {Promise<boolean>} false: something may be, or that is not known
 */
export async function vmHoldsNothing(ctx) {
  const disk = await findDisk(/** @type {any} */ (ctx), vmPaths(ctx.homedir))
  return disk.kind === 'none' ? vmProvenOff(ctx) : isFirstStartOpen(disk)
}

/**
 * Forward host 127.0.0.1:hostPort to guestPort live via QMP. Idempotent for an identical mapping; a rule of Kovo's for that port that
 * leads elsewhere, as the one for ssh, stays. Another process of Kovo's may do the same at the same time: each has its turn.
 * @param {VmCtx} ctx
 * @param {Forward} forward
 * @returns {Promise<ForwardResult>}
 */
export async function forwardPort(ctx, { hostPort, guestPort }) {
  for (const port of [hostPort, guestPort]) {
    if (!Number.isInteger(port) || port < 1 || port > 65_535) return { kind: 'failed', reason: `invalid port ${port}` }
  }
  return changeForwards(ctx, p => forwardInTurn(ctx, p, { hostPort, guestPort }))
}

/**
 * @template R @param {VmCtx} ctx @param {(p: ReturnType<typeof vmPaths>) => Promise<R>} work
 * @returns {Promise<R | { kind: 'failed', reason: string }>}
 */
async function changeForwards(ctx, work) {
  const p = vmPaths(ctx.homedir)
  // Asked first: without a VM there is nothing to take turns for.
  const status = await vmStatus(ctx)
  if (status.kind !== 'running') return { kind: 'failed', reason: `the Kovo VM is not running (${status.kind})` }
  try {
    return await runStateTurn(ctx, p, () => work(p))
  } catch (error) {
    return { kind: 'failed', reason: `Kovo could not change ${p.runState}: ${error?.message ?? error}` }
  }
}

/** {@link forwardPort} for the holder of the turn. @param {Forward} forward @returns {Promise<ForwardResult>} */
async function forwardInTurn(ctx, p, { hostPort, guestPort }) {
  const runState = await readRunState(ctx, p)
  if (runState === null) return { kind: 'failed', reason: `${p.runState} is missing` }
  if (runState.forwards.some(f => f.hostPort === hostPort && f.guestPort === guestPort)) return { kind: 'ok' }
  /** @returns {Promise<ForwardResult | import('./qmp.mjs').QmpError>} */
  const set = async session => {
    const added = await humanMonitorCommand(session, `hostfwd_add ${GUEST_NET_ID} tcp:127.0.0.1:${hostPort}-:${guestPort}`)
    if (added.kind === 'ok') return { kind: 'ok' }
    // In the same words for a port of another program and for one that QEMU has a rule for. It can have this very one without a record:
    // a command that was cut off left it.
    const there = added.poisoned ? added : await readForward(session, { hostPort, guestPort })
    if (there.kind === 'error') return there
    return there.isSet ? { kind: 'ok' } : { kind: 'taken', reason: added.reason }
  }
  const result = await withQmp(ctx, p, set)
  if (result.kind !== 'ok') {
    return { kind: result.kind === 'taken' ? 'taken' : 'failed', reason: `port forward ${hostPort}->${guestPort}: ${result.reason}` }
  }
  await saveRunState(ctx, p, { ...runState, forwards: [...runState.forwards, { hostPort, guestPort }] })
  return { kind: 'ok' }
}

/** A rule of QEMU's in `info usernet`: `TCP[HOST_FORWARD]  12  127.0.0.1  8000  10.0.2.15  8000  0  0`. */
const FORWARD_RULE = /^\s*TCP\[HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)\s+\S+\s+(\d+)\s/

/**
 * Does QEMU have this very rule? @param {import('./qmp.mjs').QmpSession} session @param {Forward} forward
 * @returns {Promise<{ kind: 'read', isSet: boolean } | import('./qmp.mjs').QmpError>}
 */
async function readForward(session, { hostPort, guestPort }) {
  const reply = await session.execute('human-monitor-command', { 'command-line': 'info usernet' })
  if (reply.kind === 'error') return reply
  const rules = String(reply.value).split(/\r?\n/).map(line => FORWARD_RULE.exec(line))
  return { kind: 'read', isSet: rules.some(rule => Number(rule?.[1]) === hostPort && Number(rule?.[2]) === guestPort) }
}

/** QEMU answers a removal with a sentence, also when it went well. A forward that is not there is as good as removed. */
const FORWARD_GONE = /^host forwarding rule for \S+ (removed|not found)$/

/** @param {import('./qmp.mjs').QmpSession} session @param {number} hostPort */
async function removeForward(session, hostPort) {
  const reply = await humanMonitorCommand(session, `hostfwd_remove ${GUEST_NET_ID} tcp:127.0.0.1:${hostPort}`)
  return reply.kind === 'error' && FORWARD_GONE.test(reply.reason) ? { kind: /** @type {const} */ ('ok'), value: '' } : reply
}

/**
 * Give every port of this computer back that {@link forwardPort} took, while the VM runs on: QEMU holds them, whatever ends in the guest.
 * @param {VmCtx} ctx @returns {Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>}
 */
export async function closeForwards(ctx) {
  return changeForwards(ctx, p => closeInTurn(ctx, p))
}

/** {@link closeForwards} for the holder of the turn. @returns {Promise<{ kind: 'ok' } | { kind: 'failed', reason: string }>} */
async function closeInTurn(ctx, p) {
  const runState = await readRunState(ctx, p)
  if (runState === null) return { kind: 'failed', reason: `${p.runState} is missing or damaged` }
  let { forwards } = runState
  const reply = await withQmp(ctx, p, async session => {
    for (const { hostPort } of runState.forwards) {
      const removed = await removeForward(session, hostPort)
      if (removed.kind === 'error') return { ...removed, reason: `port ${hostPort}: ${removed.reason}` }
      forwards = forwards.filter(f => f.hostPort !== hostPort)
    }
    return { kind: 'ok', value: '' }
  })
  await saveRunState(ctx, p, { ...runState, forwards })
  return reply.kind === 'error' ? { kind: 'failed', reason: reply.reason } : { kind: 'ok' }
}

/**
 * Make the way to Docker in the VM again, which an earlier command made and which ends with the sleep of a laptop, for example. For who
 * only looks: nothing starts, and nothing is done where the VM does not run. Another command that has the turn goes first: it may make the
 * way itself, start the VM anew or stop it.
 * @param {VmCtx} ctx @returns {Promise<boolean>} whether the way is there
 */
export async function reconnect(ctx) {
  const runs = async () => (await vmStatus(ctx)).kind === 'running'
  if (!(await runs())) return false
  const way = await inTurn(ctx, async p => {
    const sshPort = await sshPortOf(ctx, p)
    return sshPort !== null && (await runs()) ? ensureDockerForward(ctx, p, sshPort) : null
  })
  return way?.kind === 'ok'
}

/**
 * Stop the VM: drop the Docker forward, ACPI powerdown via QMP (`poweroff` over ssh when QMP is dead), then SIGKILL after the
 * grace period. The guest stops its labs first, and that has no limit but their own stop times ({@link waitForGuest}).
 * @param {VmCtx} ctx
 * @returns {Promise<StopResult>}
 */
export async function stopVm(ctx) {
  return inTurn(ctx, p => stopInTurn(ctx, p))
}

/**
 * A command that starts the VM waits until this one is done with it, and this one waits for that.
 * @template R @param {VmCtx} ctx @param {(p: ReturnType<typeof vmPaths>) => Promise<R>} work
 * @returns {Promise<R | { kind: 'failed', reason: string }>}
 */
async function inTurn(ctx, work) {
  const p = vmPaths(ctx.homedir)
  let endTurn
  try {
    endTurn = await vmTurn(ctx, p)
  } catch (error) {
    return { kind: 'failed', reason: `Kovo could not write to ${p.run}: ${error?.message ?? error}` }
  }
  try {
    return await work(p)
  } finally {
    endTurn()
  }
}

/** {@link stopVm} for the holder of the turn. @returns {Promise<StopResult>} */
async function stopInTurn(ctx, p) {
  await stopDockerForward(ctx, p)
  const pid = await livePid(ctx, p)
  /** @type {'powerdown' | 'killed' | 'not_running'} */
  let how = 'not_running'
  if (pid !== null) {
    const reply = await withQmp(ctx, p, session => session.execute('system_powerdown'))
    if (reply.kind === 'error') ctx.log(`kovo vm: system_powerdown failed: ${reply.reason}`)
    const asked = reply.kind !== 'error' || (await powerOffBySsh(ctx, p))
    if (asked && (await waitForGuest(ctx, p, pid))) how = 'powerdown'
    if (how !== 'powerdown') {
      await ctx.exec('kill', ['-KILL', String(pid)], { timeoutMs: SSH_TIMEOUT_MS })
      if (!(await waitForExit(ctx, p, KILL_POLLS))) {
        return { kind: 'failed', reason: `the Kovo VM process ${pid} did not exit after SIGKILL` }
      }
      how = 'killed'
    }
  }
  await runStateTurn(ctx, p, async () => {
    for (const file of runFiles(p)) await ctx.fs.rm(file, { recursive: true, force: true })
  })
  return { kind: 'stopped', how }
}

/**
 * Stop the VM and delete only Kovo's VM files (`~/.kovo/vm`) and the run sockets / state it created.
 * @param {VmCtx} ctx
 * @returns {Promise<{ kind: 'removed', removed: string[] } | { kind: 'failed', reason: string }>}
 */
export async function removeVm(ctx) {
  return inTurn(ctx, async p => {
    const stopped = await stopInTurn(ctx, p)
    if (stopped.kind === 'failed') return stopped
    await ctx.fs.rm(p.vm, { recursive: true, force: true })
    return { kind: /** @type {const} */ ('removed'), removed: [p.vm, ...runFiles(p)] }
  })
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

/** @returns {Promise<boolean>} the guest took the order */
async function powerOffBySsh(ctx, p) {
  const runState = await readRunState(ctx, p)
  if (runState === null) return false
  const asked = await ssh(ctx, p, runState.sshPort, ['poweroff'])
  if (asked.code !== 0) ctx.log(`kovo vm: poweroff over ssh failed: ${commandFailure(asked)}`)
  return asked.code === 0
}

/** The port of the guest's ssh, or null when Kovo's note about this run is gone. */
const sshPortOf = async (ctx, p) => (await readRunState(ctx, p))?.sshPort ?? null

/**
 * Wait until a VM that was told to shut down has ended; false when it runs on {@link POWERDOWN_POLLS} tries after its labs. As long
 * as the guest says that it stops them, no try counts. It is asked next to the tries: a guest that is dead costs no more time, and
 * one that is only slow to answer is still heard.
 * @param {VmCtx} ctx @param {number} pid QEMU
 */
async function waitForGuest(ctx, p, pid) {
  const tell = sayChanges(ctx)
  const sshPort = await sshPortOf(ctx, p)
  /** @type {Awaited<ReturnType<typeof guestLabs>>} */
  let labs = { kind: 'silent' }
  let [asking, stopped] = [false, false]
  const ask = async () => {
    asking = true
    labs = await guestLabs(ctx, p, sshPort)
    asking = false
  }
  for (let left = POWERDOWN_POLLS; left > 0; left--) {
    if ((await livePid(ctx, p)) === null) break
    if (!asking) void ask()
    await ctx.sleep(POWERDOWN_POLL_MS)
    if (labs.kind !== 'stopping') continue
    tell(guestStopLine(labs, pid, ctx.now()))
    stopped = true
    left = POWERDOWN_POLLS + 1
  }
  const ended = (await livePid(ctx, p)) === null
  if (ended && stopped) tell("Kovo's VM has shut down; going on")
  return ended
}

async function waitForExit(ctx, p, polls) {
  for (let i = 0; i < polls; i++) {
    if ((await livePid(ctx, p)) === null) return true
    await ctx.sleep(POWERDOWN_POLL_MS)
  }
  return (await livePid(ctx, p)) === null
}

/**
 * @template R @param {(session: import('./qmp.mjs').QmpSession) => Promise<R>} fn
 * @returns {Promise<R | import('./qmp.mjs').QmpError>}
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
