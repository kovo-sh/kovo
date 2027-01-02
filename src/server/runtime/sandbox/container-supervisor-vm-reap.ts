/**
 * Snapshot-VM processes of a lab run: reading them from the host's `/proc`, signalling only a verified carrier of one of
 * a clone's names ({@link vmNameIn}), and removing a VM's dirs once a scan proves its processes gone. Who drives a pass, and how it waits,
 * is up to `ContainerSupervisorReaper`.
 */
import { channel } from 'node:diagnostics_channel'
import { readdirSync, readFileSync, readlinkSync } from 'node:fs'
import { isOk } from '../../core/fx/result.ts'
import { safeRemoveLabTempDir } from '../../lab-proxy.ts'
import { LAB_VM_DIR_PREFIX } from './container-supervisor-contract.ts'
import type {
  LabVmCloneRecord,
  LabVmTemplateRecord,
  VmProcessTable,
} from './container-supervisor-contract.ts'
import { errorText } from './container-supervisor-registry.ts'
import { readProcStartTicks } from './worker-backend-owner.ts'

/** `read()`, or `fallback` when the process is gone or another user's (never one of our VMs). */
function procRead<T>(read: () => T, fallback: T): T {
  try {
    return read()
  } catch (err) {
    switch ((err as NodeJS.ErrnoException).code) {
      case 'ENOENT':
      case 'ESRCH':
      case 'EACCES':
      case 'EPERM':
        return fallback
      default:
        throw err
    }
  }
}

/** The host's `/proc`. */
export const PROC_VM_PROCESSES: VmProcessTable = {
  pids: () => readdirSync('/proc').map(Number).filter(Number.isSafeInteger),
  cmdline: pid => procRead(() => readFileSync(`/proc/${pid}/cmdline`, 'utf8'), ''),
  identity: pid => {
    const pidNs = procRead(() => readlinkSync(`/proc/${pid}/ns/pid`), null)
    const stat = procRead(() => readFileSync(`/proc/${pid}/stat`, 'utf8'), '')
    // `pid (comm) state ppid pgrp ...`: comm may itself hold spaces and parentheses.
    const [state = '', , pgrp = ''] = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
    if (pgrp === '') return null
    const exited = state === 'Z' || state === 'X'
    return { pidNs, startTicks: readProcStartTicks(pid), pgid: Number(pgrp), exited }
  },
  killGroup: pgid => {
    try {
      process.kill(-pgid, 'SIGKILL')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
  },
}

const vmCloneReaped = channel('lab.supervisor.vm_clone_reaped')

/** Pause between two looks at a killed VM that has not exited yet. */
export const VM_EXIT_POLL_MS = 10

export type VmCustody = {
  readonly vmTemplates: readonly LabVmTemplateRecord[]
  readonly vmClones: readonly LabVmCloneRecord[]
}
/** `vmTemplates` / `vmClones`: what is left. */
export type VmReap = VmCustody & { readonly dirsRemoved: number }

/**
 * The name of `vm` that `cmdline` carries, if any: a clone's QEMU carries its token, a capture's and a `guestfwd` relay
 * (its own process group) only the socket directory.
 */
export const vmNameIn = (
  cmdline: string,
  vm: Pick<LabVmCloneRecord, 'vmToken' | 'socketDir'>,
): string | undefined => [vm.vmToken, vm.socketDir].find(name => cmdline.includes(name))

/**
 * SIGKILL the process group of `pid` if, read twice, it is still the same process of this pid namespace and still carries
 * `token`. Returns the signalled group, `null` for a pid that exited or was recycled (spared; the next scan decides), and
 * throws when a live carrier of the token may not be signalled.
 */
export function killVmGroup(
  table: VmProcessTable,
  pid: number,
  token: string,
  pidNs: string,
): number | null {
  const first = table.identity(pid)
  if (!first || !table.cmdline(pid).includes(token)) return null
  const now = table.identity(pid)
  if (!now || now.exited || now.startTicks !== first.startTicks || now.pidNs !== first.pidNs)
    return null
  if (now.pidNs !== pidNs || now.startTicks === null)
    throw new Error(`pid ${pid} carries its token but has another or unreadable identity`)
  if (now.pgid <= 1 || now.pgid === table.identity(process.pid)?.pgid)
    throw new Error(`pid ${pid} shares process group ${now.pgid} with this process or init`)
  table.killGroup(now.pgid)
  return now.pgid
}

/**
 * Kill `vms`' processes and, only once a scan proves them gone, remove their dirs. Yields whenever it needs a pause, so
 * recovery awaits it and the exit pass blocks on it. Whatever stays unproven at `deadlineAtMs` is returned as left.
 */
export function* reapVms(
  runId: string,
  vms: VmCustody,
  table: VmProcessTable,
  ownPidNs: string | null,
  deadlineAtMs: number,
): Generator<void, VmReap> {
  let dirsRemoved = 0
  const removeDir = (dir: string): boolean => {
    const removal = safeRemoveLabTempDir(dir, [LAB_VM_DIR_PREFIX])
    if (isOk(removal) && removal.value === 'removed') dirsRemoved += 1
    return isOk(removal)
  }
  const keep = (what: string, why: string): void =>
    console.warn(`[container-supervisor] lab run ${runId}: ${what} retained: ${why}`)
  const groups = new Map<string, Set<number>>()
  /** Whether any process of the clone is left, after signalling all that are; throws when it cannot be reaped. */
  const isLive = (clone: LabVmCloneRecord): boolean => {
    const { vmToken, pidNs } = clone
    if (pidNs !== ownPidNs) throw new Error(`claimed in pid namespace ${pidNs}`)
    const signalled = groups.get(vmToken) ?? new Set<number>()
    groups.set(vmToken, signalled)
    let live = false
    for (const pid of table.pids()) {
      const name = vmNameIn(table.cmdline(pid), clone)
      if (name !== undefined) {
        live = true
        const pgid = killVmGroup(table, pid, name, pidNs)
        if (pgid !== null) signalled.add(pgid)
      } else if (signalled.size > 0) {
        const member = table.identity(pid)
        if (member && !member.exited && signalled.has(member.pgid)) live = true
      }
    }
    return live
  }
  const vmClones: LabVmCloneRecord[] = []
  let waiting = vms.vmClones
  while (waiting.length > 0) {
    const live: LabVmCloneRecord[] = []
    for (const clone of waiting) {
      try {
        if (isLive(clone)) live.push(clone)
        else if (removeDir(clone.overlayDir) && removeDir(clone.socketDir))
          vmCloneReaped.publish({ runId })
        else throw new Error('its dirs could not be removed')
      } catch (err) {
        vmClones.push(clone)
        keep(`VM clone ${clone.vmToken}`, errorText(err))
      }
    }
    waiting = live
    if (waiting.length === 0) break
    if (Date.now() >= deadlineAtMs) {
      for (const clone of waiting) keep(`VM clone ${clone.vmToken}`, 'still running after SIGKILL')
      vmClones.push(...waiting)
      break
    }
    yield
  }
  const vmTemplates = vms.vmTemplates.filter(({ templateDir, pidNs }) => {
    try {
      if (vmClones.length > 0) throw new Error('a clone of the run is left')
      if (pidNs !== ownPidNs) throw new Error(`claimed in pid namespace ${pidNs}`)
      const user = table.pids().find(pid => table.cmdline(pid).includes(templateDir))
      if (user !== undefined) throw new Error(`pid ${user} still names it`)
      if (!removeDir(templateDir)) throw new Error('it could not be removed')
      return false
    } catch (err) {
      keep(`VM template ${templateDir}`, errorText(err))
      return true
    }
  })
  return { vmTemplates, vmClones, dirsRemoved }
}
