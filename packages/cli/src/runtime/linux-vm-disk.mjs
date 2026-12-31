// The Kovo VM's disk and the small files that say what it is. The disk holds Kovo's data and those files are easy to lose,
// so a missing one never means "no disk": a disk is only ever created where there is none (an exclusive link), and a disk
// Kovo cannot make sense of is kept under another name.
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { takeTurn } from '../setup-lock.mjs'

/**
 * @typedef {import('./linux-vm.mjs').VmCtx} VmCtx
 * @typedef {ReturnType<typeof import('./linux-vm.mjs').vmPaths>} VmPaths
 * @typedef {{ instanceId: string, baseImage?: string, diskGb?: number, firstStart?: true }} Instance `instance.json`.
 *   `firstStart`: Kovo made this disk and its first start has not finished, so there is no data on it yet
 * @typedef {{ kind: 'none' } | { kind: 'recorded', instance: Instance } | { kind: 'unrecorded', instance: Instance | null }}
 *   VmDisk `recorded`: provisioned, with everything needed to start it. `unrecorded`: a disk is there, and something that
 *   says so is not: a first start that was cut short, or data whose small files were lost
 * @typedef {{ kind: 'failed', reason: string }} Failed
 */

const QEMU_IMG_TIMEOUT_MS = 60_000
/** The names {@link setDiskAside} gives. */
export const KEPT_DISK = /^disk\.kept-.+\.qcow2$/

/** @param {VmCtx} ctx @param {string} path */
export async function exists(ctx, path) {
  try {
    await ctx.fs.access(path)
    return true
  } catch {
    return false
  }
}

/** The text of a file; null only when there is none. @param {VmCtx} ctx @param {string} path */
export async function readOrNull(ctx, path) {
  try {
    return await ctx.fs.readFile(path, 'utf8')
  } catch (error) {
    const code = /** @type {any} */ (error)?.code
    if (code === 'ENOENT') return null
    throw error
  }
}

/** Write a small file whole or not at all, also through a crash or on a full disk. */
export async function writeWhole(ctx, path, text, mode) {
  const tmp = `${path}.${randomUUID()}`
  try {
    await ctx.fs.writeFile(tmp, text, { mode, flush: true })
    await ctx.fs.rename(tmp, path)
  } catch (error) {
    await ctx.fs.rm(tmp, { recursive: true, force: true })
    throw error
  }
}

/** A record with an instance id; null when it is missing or not whole. @returns {Promise<Instance | null>} */
async function readRecord(ctx, path) {
  try {
    const record = JSON.parse(await ctx.fs.readFile(path, 'utf8'))
    return typeof record?.instanceId === 'string' ? record : null
  } catch (error) {
    if (error instanceof SyntaxError || error?.code === 'ENOENT') return null
    throw error
  }
}

/** @param {VmCtx} ctx @param {VmPaths} p @returns {Promise<VmDisk>} */
export async function findDisk(ctx, p) {
  if (!(await exists(ctx, p.disk))) return { kind: 'none' }
  const instance = await readRecord(ctx, p.instance)
  const provisioned = await readRecord(ctx, p.provisioned)
  const keys = (await exists(ctx, p.sshKey)) && (await exists(ctx, p.sshPub))
  // Both name the same instance, so a record left by an earlier disk says nothing about this one.
  if (instance !== null && keys && provisioned?.instanceId === instance.instanceId) return { kind: 'recorded', instance }
  return { kind: 'unrecorded', instance }
}

/**
 * Has Docker on this disk never been there for anybody but Kovo? Until {@link recordProvisioned} no command reaches it from outside the
 * guest. Lost or damaged small files say nothing about that. @param {VmDisk} disk
 */
export const isFirstStartOpen = disk => disk.kind === 'unrecorded' && disk.instance?.firstStart === true

function qemuImg(ctx, artifacts, args) {
  const [cmd, ...prefix] = artifacts.qemuImg.argv
  return ctx.exec(cmd, [...prefix, ...args], { env: artifacts.qemuImg.env, timeoutMs: QEMU_IMG_TIMEOUT_MS })
}

const output = r => (r.stderr || r.stdout).trim() || `exit ${r.code}`

/**
 * A new overlay disk with its instance id. It is made under a private name and linked to `p.disk`, which fails when
 * anything is there: `qemu-img create` itself would write over it.
 * @returns {Promise<{ kind: 'created', instance: Instance } | Failed>}
 */
export async function createDisk(ctx, p, artifacts, diskGb) {
  const tmp = `${p.disk}.${randomUUID()}`
  try {
    const made = await qemuImg(ctx, artifacts, [
      'create', '-f', 'qcow2', '-F', 'qcow2', '-b', artifacts.baseImage, tmp, `${diskGb}G`,
    ])
    if (made.code !== 0) return { kind: 'failed', reason: `qemu-img could not create the VM disk: ${output(made)}` }
    await ctx.fs.link(tmp, p.disk)
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error
    const reason = `${p.disk} is already there, so Kovo made no new VM disk over it. If it is a link to a drive that is not ` +
      'connected, connect that drive.'
    return { kind: 'failed', reason }
  } finally {
    await ctx.fs.rm(tmp, { recursive: true, force: true })
  }
  return { kind: 'created', instance: await newInstance(ctx, p, { baseImage: artifacts.baseImage, diskGb, firstStart: true }) }
}

/**
 * Give the disk a new instance id. The guest's cloud-init then provisions it once more: that finishes a provisioning that
 * was cut short (cloud-init never repeats a step it began), lets in a new ssh key, and leaves installed packages and
 * Docker's data as they are. It also makes new host keys, so the pinned one goes.
 * @param {VmCtx} ctx @param {VmPaths} p @param {Omit<Instance, 'instanceId'>} known @returns {Promise<Instance>}
 */
export async function newInstance(ctx, p, known) {
  const instance = { ...known, instanceId: `kovo-${randomUUID()}` }
  await ctx.fs.rm(p.knownHosts, { recursive: true, force: true })
  await writeWhole(ctx, p.instance, `${JSON.stringify(instance)}\n`, 0o600)
  return instance
}

/** The guest is provisioned: say so, last. @param {VmCtx} ctx @param {VmPaths} p @param {Instance} instance */
export async function recordProvisioned(ctx, p, { firstStart: _, ...instance }) {
  await writeWhole(ctx, p.instance, `${JSON.stringify(instance)}\n`, 0o600)
  await writeWhole(ctx, p.provisioned, `${JSON.stringify({ instanceId: instance.instanceId })}\n`, 0o600)
}

/**
 * Can the disk that is there be used at all? Only what reading it says counts: one that is no VM disk, or that QEMU marked as
 * corrupt (it never starts from such a disk again), is set aside. A disk this user may not open, or a qemu-img that does not
 * run or was ended before it said anything, proves nothing. `-U` reads without a lock, so a disk that a running QEMU holds is
 * not taken for a broken one.
 * @param {VmCtx} ctx @param {VmPaths} p @param {import('./linux-vm.mjs').VmArtifacts} artifacts
 * @returns {Promise<{ kind: 'ok' } | { kind: 'kept' | 'unchecked', reason: string }>} `kept`: damaged, and set aside
 */
export async function checkDisk(ctx, p, artifacts) {
  const unchecked = why => ({ kind: /** @type {const} */ ('unchecked'), reason: `Kovo could not check its VM disk ${p.disk}: ${why}.` })
  try {
    await (await ctx.fs.open(p.disk, 'r')).close()
  } catch (error) {
    return unchecked(`it cannot be opened (${error?.code ?? error})`)
  }
  const info = await qemuImg(ctx, artifacts, ['info', '-U', '-f', 'qcow2', p.disk])
  if (info.code === 0) {
    if (!/^\s*corrupt: true\s*$/m.test(info.stdout)) return { kind: 'ok' }
    return setDiskAside(ctx, p, 'The disk of its VM is marked as corrupt, and QEMU does not start from such a disk.')
  }
  const version = await qemuImg(ctx, artifacts, ['--version'])
  if (version.code !== 0) return unchecked(`qemu-img does not run (${output(version)})`)
  if (info.stderr.trim() === '') return unchecked(`qemu-img ended without an answer (${output(info)})`)
  return setDiskAside(ctx, p, `Kovo could not read the disk of its VM (${output(info)}).`)
}

/**
 * Keep a disk Kovo cannot use under a new name. The next start makes a new one, and only then: the user is told first.
 * @param {VmCtx} ctx @param {VmPaths} p @param {string} why @returns {Promise<{ kind: 'kept', reason: string }>}
 */
export async function setDiskAside(ctx, p, why) {
  const kept = join(p.vm, `disk.kept-${new Date().toISOString().replace(/[:.]/g, '-')}.qcow2`)
  await ctx.fs.rename(p.disk, kept)
  ctx.log(`kovo vm: disk kept as ${kept}: ${why}`)
  const reason = `The disk of Kovo's VM is now kept as ${kept}, with any earlier runs and test accounts on it. ` +
    `Run setup again to make a new, empty one. ${why}`
  return { kind: 'kept', reason }
}

/**
 * One start at a time: a second one waits for the first, then finds its VM. Without this it would take a VM that is being
 * provisioned for an unfinished one and restart it. A holder that died is taken over.
 * @param {VmCtx} ctx @param {VmPaths} p @param {(owner: import('../setup-lock.mjs').LockRecord) => unknown} onWait
 * @returns {Promise<() => void>} ends the turn
 */
export async function startTurn(ctx, p, onWait) {
  return takeTurn(join(p.run, 'vm-start.lock'), ctx.sleep, onWait)
}
