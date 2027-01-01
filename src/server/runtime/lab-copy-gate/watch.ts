/**
 * Runs the lab copy gate as a process of its own and sees how it ends (`layer: runtime`), for the gate that runs next
 * (`LabCopyGate.recover`). Nobody else knows for sure: an engine with a containerd before 2.3 loses the event of a container
 * that ran out of its memory, or has it only after the restart, and the exit code is the same when somebody killed the gate.
 *
 * So two are asked that had to speak before the process was gone. The kernel counts a process before it ends it for want of
 * memory. Node says so itself before it gives up, when its heap has no room for one more large piece.
 *
 * This process can be ended too, before its note is in the journal: by who kills the whole container, or by the kernel while
 * something else holds the memory. Then nobody knows how the gate ended, and the gate that runs next says just that.
 *
 * It shares the memory of the gate's container, so this file loads next to nothing but Node's own modules.
 */
import { once } from 'node:events'
import { existsSync, readFileSync } from 'node:fs'
import { constants } from 'node:os'
import { createInterface } from 'node:readline'
import { spawnDisposable } from '../disposable-handles.ts'

/** Where the kernel counts, in a container, the processes of it that it ended for want of memory: cgroup v2, and v1. */
export const OOM_COUNTS = [
  '/sys/fs/cgroup/memory.events',
  '/sys/fs/cgroup/memory/memory.oom_control',
] as const

export interface GateEnd {
  /** As a shell would name it: 128 and the number of the signal that ended the gate. */
  readonly exitCode: number
  readonly why: 'out_of_memory' | 'not_known'
}

/** Whether the kernel ended a process of this container for want of memory since the container started. */
function kernelEndedOne(oomCounts: readonly string[]): boolean {
  const file = oomCounts.find(path => existsSync(path))
  if (file === undefined) return false
  const lines = readFileSync(file, 'utf8').split('\n')
  return lines.some(line => line.startsWith('oom_kill ') && Number(line.split(' ')[1]) > 0)
}

/** Node's last words when it ends itself: `OOMErrorHandler` in its `node_errors.cc`. The gate's own lines are JSON. */
const isLackOfMemory = (line: string): boolean =>
  line.startsWith('FATAL ERROR: ') && line.endsWith(' out of memory')

/**
 * Runs `node <args>` to its end and passes on the signals that stop it. The first of the files `oomCounts` that is there has the
 * kernel's count ({@link OOM_COUNTS}).
 */
export async function watch(
  args: readonly string[],
  oomCounts: readonly string[],
): Promise<GateEnd> {
  let teardown = (): unknown => undefined
  const host = { defer: (fn: () => unknown): void => void (teardown = fn) }
  const { child: gate } = spawnDisposable(host, process.execPath, args, {
    stdio: ['ignore', 'inherit', 'pipe'],
  })
  const passOn = (signal: NodeJS.Signals): void => void gate.kill(signal)
  process.on('SIGTERM', passOn).on('SIGINT', passOn)
  try {
    if (gate.stderr === null) throw new Error('the gate has no stream for its errors')
    gate.stderr.pipe(process.stderr, { end: false })
    let nodeSaidSo = false
    createInterface({ input: gate.stderr }).on('line', line => {
      if (isLackOfMemory(line)) nodeSaidSo = true
    })
    // Settles once the last of its words is read too.
    const [code, signal] = (await once(gate, 'close')) as [number, null] | [null, NodeJS.Signals]
    if (signal === null) return { exitCode: code, why: 'not_known' }
    const ranOut =
      signal === 'SIGKILL' ? kernelEndedOne(oomCounts) : signal === 'SIGABRT' && nodeSaidSo
    return {
      exitCode: 128 + constants.signals[signal],
      why: ranOut ? 'out_of_memory' : 'not_known',
    }
  } finally {
    process.off('SIGTERM', passOn).off('SIGINT', passOn)
    await teardown()
  }
}
