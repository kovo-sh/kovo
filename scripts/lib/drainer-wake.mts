import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

/** Rewritten on every wake (a landed ticket, a finished DAG node) under the state root. */
export const DRAINER_WAKE_STAMP = 'drainer-wake.stamp'

function publishStamp(dir: string, reason: string): void {
  const stamp = join(dir, DRAINER_WAKE_STAMP)
  const tmp = `${stamp}.tmp.${process.pid}`
  let ownsTemp = false
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const fd = openSync(tmp, 'wx', 0o600)
    ownsTemp = true
    try {
      writeFileSync(fd, JSON.stringify({ at: Date.now(), reason }))
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, stamp)
  } catch {
    if (!ownsTemp) return // Another writer may own this path.
    try {
      rmSync(tmp, { force: true })
    } catch {
      return // Cleanup is best effort when the state directory is unavailable.
    }
  }
}

function readDrainerPid(dir: string): number | null {
  const fd = openSync(
    join(dir, 'coord-backlog-drainer.pid'),
    constants.O_RDONLY | constants.O_NONBLOCK,
  )
  try {
    if (!fstatSync(fd).isFile()) return null
    const raw = readFileSync(fd, 'utf8').trim()
    if (!/^\d+$/.test(raw)) return null
    const pid = Number(raw)
    return Number.isSafeInteger(pid) && pid > 0 ? pid : null
  } finally {
    closeSync(fd)
  }
}

/** Publish the latest wake before nudging the drainer. Delivery is best effort. */
export function signalDrainerWake({
  stateDir,
  reason,
  env = process.env,
}: {
  stateDir?: string
  reason: string
  env?: NodeJS.ProcessEnv
}): void {
  try {
    const dir = stateDir ? resolve(stateDir) : resolveKovoStateDir(env)
    publishStamp(dir, reason)
    const pid = readDrainerPid(dir)
    if (pid !== null) process.kill(pid, 'SIGUSR1')
  } catch {
    return // Missing or stale PID files are normal when the drainer is stopped.
  }
}
