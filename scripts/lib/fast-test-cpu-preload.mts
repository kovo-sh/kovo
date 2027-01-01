/**
 * Fast-test CPU-time preload (`--import` in every isolated `node --test` child of `scripts/run-fast-tests.sh`,
 * wired by `fastTestCpuProbe` in `scripts/lib/fast-test-cpu.mts`).
 *
 * When `KOVO_FAST_TEST_CPU_FILE` is set, the preload removes it from `process.env` (so nested `node` processes a
 * test spawns never overwrite the file) and, on process exit, writes this test process's CPU time:
 *   - `selfCpuUs`: own user + system CPU (`process.resourceUsage()`, microseconds);
 *   - `childCpuMs`: user + system CPU of every reaped descendant (`reapedChildCpuMs`, Linux and macOS), or `childCpuError`,
 *     why it could not be read (the runner then reports the CPU time as unavailable, and the test keeps its own exit).
 * A process that never reaches `exit` (wall-clock SIGKILL) writes nothing.
 */
import { writeFileSync } from 'node:fs'
import { metrology } from './gate-unit-metrology.mts'
import { reapedChildCpuMs } from './host-counters.mts'

const CPU_FILE_ENV = 'KOVO_FAST_TEST_CPU_FILE'

function childCpu(): { childCpuMs: number } | { childCpuError: string } {
  try {
    return { childCpuMs: reapedChildCpuMs(metrology()) }
  } catch (err) {
    return { childCpuError: (err as Error).message.split('\n')[0]! }
  }
}

const cpuFile = process.env[CPU_FILE_ENV]
if (cpuFile) {
  delete process.env[CPU_FILE_ENV]
  process.on('exit', () => {
    const { userCPUTime, systemCPUTime } = process.resourceUsage()
    writeFileSync(
      cpuFile,
      JSON.stringify({ selfCpuUs: userCPUTime + systemCPUTime, ...childCpu() }),
    )
  })
}
