/**
 * The one consumer-flock acquire (`<gate state dir>/merge-queue.lock`). Every merge-train consumer (the rolling
 * train's cycle boundary, the direct `--once --branches` pass, the red-revert attempt) takes the flock through
 * `acquireConsumerFlock`, which yields to a live operator `--fast-lane` wait (`fast-lane-wait.json` beside the
 * consumer's `main-red.lock`, merge-train-fast-lane-wait.mts) instead of racing it at the boundary. The marker is read
 * before the acquire and re-read once the flock is held (a fast lane that published its wait between the two still
 * wins: the flock is released unused). The fast lane's own acquire is `acquireConsumerFlockAsFastLane`: it never
 * yields to its own marker. merge-stream.sh takes the flock through this file's CLI (`hold`), never a raw `flock`.
 * Guard: scripts/static-invariants/consumer-flock-via-helper.mts.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { bootIdentity, ownerAlive, type BootIdentity } from './boot-safe-lock.mts'
import { fastLaneWaitBeside, type FastLaneWait } from './merge-train-fast-lane-wait.mts'
import { acquireQueueLock } from './merge-train-queue-store.mts'

export type ConsumerFlock = NonNullable<ReturnType<typeof acquireQueueLock>>

/** `acquired` the caller holds the flock; `yield_fast_lane` a fast lane waits (flock untaken); `busy` held elsewhere. */
export type ConsumerFlockAcquire =
  | { readonly kind: 'acquired'; readonly lock: ConsumerFlock }
  | { readonly kind: 'yield_fast_lane'; readonly fastLane: FastLaneWait }
  | { readonly kind: 'busy' }

/** The consumer flock path in a gate state dir (the only place the lock file name is spelled). */
export function consumerFlockPath(gateStateDir: string): string {
  return join(gateStateDir, 'merge-queue.lock')
}

/** Non-blocking consumer acquire that yields to a waiting fast lane (`redLock`: the consumer's `main-red.lock`). */
export function acquireConsumerFlock(lockPath: string, redLock: string): ConsumerFlockAcquire {
  const waiting = fastLaneWaitBeside(redLock)
  if (waiting) return { kind: 'yield_fast_lane', fastLane: waiting }
  const lock = acquireQueueLock(lockPath, 0)
  if (!lock) return { kind: 'busy' }
  const late = fastLaneWaitBeside(redLock)
  if (!late) return { kind: 'acquired', lock }
  lock.release()
  return { kind: 'yield_fast_lane', fastLane: late }
}

/** The `--fast-lane` acquire (merge-train-stall.mts `waitForFlock`): never yields to its own wait marker. */
export function acquireConsumerFlockAsFastLane(lockPath: string): ConsumerFlock | null {
  return acquireQueueLock(lockPath, 0)
}

/** The log line a consumer writes when it yields the flock to a waiting fast lane. */
export function yieldFastLaneLine(w: FastLaneWait): string {
  return `YIELD_FAST_LANE pid=${w.pid} branches=${w.branches.join(',')}`
}

const HOLD_POLL_MS = 200

/** The `pid=` of the consumer flock's `.owner` record, or `unknown`. */
function ownerPid(lockPath: string): string {
  try {
    return /^pid=(\d+)$/m.exec(readFileSync(`${lockPath}.owner`, 'utf8'))?.[1] ?? 'unknown'
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'unknown'
    throw err
  }
}

/**
 * merge-stream.sh's consumer acquire (`hold <gateStateDir> <ownerPid> <readyFile> <timeoutSec>`): polls
 * `acquireConsumerFlock` until it holds the flock or `timeoutSec` passes (exit 75), yielding to every live fast-lane
 * wait. `readyFile` carries the state to the shell: `waiting <holder pid>`, `YIELD_FAST_LANE …`, then `locked`. Once
 * locked, `.owner` names `ownerPid` (the merge-stream run) and the flock is held until that pid dies or this process
 * is signalled; it exits 0 without acquiring when `ownerPid` dies first. The owner is judged by `ownerId`, its boot
 * identity captured once by `main` at start (boot-safe-lock.mts `ownerAlive`, re-checked every poll), so a PID
 * recycled by another process never acquires or pins the flock. Exported for the recycled-PID regression test.
 */
export async function hold(
  stateDir: string,
  owner: number,
  ownerId: BootIdentity,
  ready: string,
  timeoutSec: number,
): Promise<number> {
  const lockPath = consumerFlockPath(stateDir)
  const redLock = join(stateDir, 'main-red.lock')
  const deadline = Date.now() + timeoutSec * 1000
  let said = ''
  const alive = () => ownerAlive(owner, ownerId)
  for (;;) {
    if (!alive()) return 0
    const r = acquireConsumerFlock(lockPath, redLock)
    if (r.kind === 'acquired') {
      const { lock } = r
      const onSignal = () => {
        lock.release()
        process.exit(0)
      }
      const signals = ['SIGTERM', 'SIGINT', 'SIGHUP'] as const
      for (const sig of signals) process.on(sig, onSignal)
      const since = new Date().toISOString()
      writeFileSync(
        `${lockPath}.owner`,
        `pid=${owner}\nsince=${since}\nnonce=${lock.lease.nonce}\n`,
      )
      writeFileSync(ready, 'locked\n')
      while (alive()) await sleep(HOLD_POLL_MS)
      for (const sig of signals) process.off(sig, onSignal)
      lock.release()
      return 0
    }
    const line = r.kind === 'busy' ? `waiting ${ownerPid(lockPath)}` : yieldFastLaneLine(r.fastLane)
    if (line !== said) writeFileSync(ready, `${line}\n`)
    said = line
    if (Date.now() >= deadline) return 75
    await sleep(HOLD_POLL_MS)
  }
}

async function main([
  command,
  stateDir,
  owner,
  ready,
  timeout,
]: readonly string[]): Promise<number> {
  if (!stateDir) throw new Error('usage: merge-train-consumer-flock.mts path|hold <gateStateDir> …')
  if (command === 'path') {
    console.log(consumerFlockPath(stateDir))
    return 0
  }
  if (command !== 'hold') throw new Error(`unknown consumer-flock command: ${command}`)
  const pid = Number(owner)
  const secs = Number(timeout)
  if (!Number.isSafeInteger(pid) || pid <= 0 || !ready || !Number.isSafeInteger(secs) || secs < 0)
    throw new Error(
      'usage: merge-train-consumer-flock.mts hold <gateStateDir> <ownerPid> <readyFile> <timeoutSec>',
    )
  try {
    return await hold(stateDir, pid, bootIdentity(pid), ready, secs)
  } catch (err) {
    writeFileSync(ready, `error ${(err as Error).message.split('\n')[0]}\n`)
    throw err
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
