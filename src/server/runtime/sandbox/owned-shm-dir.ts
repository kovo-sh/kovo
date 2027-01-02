/**
 * Scratch dirs under `/dev/shm` (RAM until someone deletes them) whose name records the process that owns them:
 * `<prefix><pid>-<start ticks>-XXXXXX`. `mkdtemp` creates dir and record in one step, and nothing is written inside a
 * dir that a container mounts. A SIGKILLed owner removes nothing, so later processes remove the dirs of dead owners:
 * the next worker session here (`/kovo-ipc` dirs), and every test runner start (`scripts/lib/dead-shm-dirs.mts`).
 */
import { readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import {
  classifyOwnerLiveness,
  currentPidNamespace,
  readProcStartTicks,
} from './worker-backend-owner.ts'

const SHM_ROOT = '/dev/shm'
/** Name prefix of a container's `/kovo-ipc` host dir. */
export const IPC_DIR_PREFIX = 'kovo-ipc-'
// @syntactic-regex: lexer dir name written by `ownedDirPrefix` + mkdtemp — recovers the recorded pid and start ticks
const OWNED_IPC_DIR = /^kovo-ipc-(\d+)-(\d+)-[A-Za-z0-9]{6}$/
/** The kernel's fixed inode of the initial PID namespace: only there does a PID mean the same to every process. */
const INITIAL_PID_NS = 'pid:[4026531836]'

/** `prefix` (a dir name or path ending in `-`) for `mkdtemp`, with this process as owner when its PID is host-wide. */
export function ownedDirPrefix(prefix: string): string {
  const start = readProcStartTicks()
  return start !== null && currentPidNamespace() === INITIAL_PID_NS
    ? `${prefix}${process.pid}-${start}-`
    : prefix
}

/** Remove the `/kovo-ipc` host dirs whose recorded owner is proven dead. One that cannot be removed is logged. */
export function removeDeadIpcDirs(): void {
  const pidNs = currentPidNamespace()
  if (pidNs !== INITIAL_PID_NS) return
  for (const name of readdirSync(SHM_ROOT)) {
    const owner = OWNED_IPC_DIR.exec(name)
    if (
      !owner ||
      classifyOwnerLiveness({ pid: Number(owner[1]), pidNs, startTime: owner[2]! }) !== 'dead'
    )
      continue
    try {
      rmSync(join(SHM_ROOT, name), { recursive: true, force: true })
    } catch (error) {
      console.warn(`[worker-docker] dead owner's ${name} not removed:`, error)
    }
  }
}
