/**
 * Fast-test CPU-time preload (`--import` in every isolated `node --test` child of `scripts/run-fast-tests.sh`,
 * wired by `fastTestCpuProbe` in `scripts/lib/fast-test-cpu.mts`).
 *
 * When `KOVO_FAST_TEST_CPU_FILE` is set, the preload removes it from `process.env` (so nested `node` processes a
 * test spawns never overwrite the file) and, on process exit, writes this test process's CPU time:
 *   - `selfCpuUs`: own user + system CPU (`process.resourceUsage()`, microseconds);
 *   - `childCpuTicks`: user + system CPU of every reaped descendant (`/proc/self/stat` cutime + cstime, clock
 *     ticks), or null where `/proc` is unavailable (the runner then reports the CPU time as unavailable).
 * A process that never reaches `exit` (wall-clock SIGKILL) writes nothing.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'

/** The gate unit tracer's pre-patch handles when it is installed: this metrology is never a unit read / taint. */
const raw = (Reflect.get(globalThis, Symbol.for('kovo.gate-unit-trace.raw')) as
  | Pick<typeof import('node:fs'), 'existsSync' | 'readFileSync'>
  | undefined) ?? { existsSync, readFileSync }

const CPU_FILE_ENV = 'KOVO_FAST_TEST_CPU_FILE'
const PROC_STAT = '/proc/self/stat'

/** cutime + cstime from a `/proc/<pid>/stat` line (fields 16 and 17; `comm` may contain spaces and parens). */
function reapedChildCpuTicks(stat: string): number {
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  // fields[0] is field 3 (state): cutime is field 16, cstime field 17.
  const ticks = Number(fields[13]) + Number(fields[14])
  if (!Number.isFinite(ticks)) throw new Error(`${PROC_STAT}: unparseable cutime/cstime`)
  return ticks
}

const cpuFile = process.env[CPU_FILE_ENV]
if (cpuFile) {
  delete process.env[CPU_FILE_ENV]
  process.on('exit', () => {
    const { userCPUTime, systemCPUTime } = process.resourceUsage()
    const childCpuTicks = raw.existsSync(PROC_STAT)
      ? reapedChildCpuTicks(raw.readFileSync(PROC_STAT, 'utf8'))
      : null
    writeFileSync(
      cpuFile,
      JSON.stringify({ selfCpuUs: userCPUTime + systemCPUTime, childCpuTicks }),
    )
  })
}
