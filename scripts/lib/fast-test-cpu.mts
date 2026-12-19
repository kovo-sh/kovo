/**
 * Per-test-file CPU time for `scripts/run-fast-tests.sh` (producer of the `GATE_FILE_CPU_MS` line that
 * `scripts/fleet-cpu-profile.mts` pairs with `GATE_FILE_MS` to classify slow tests as stuck-loop / host-overload).
 *
 * `fastTestCpuProbe(sandboxDir)` gives one isolated test child the `--import` preload
 * (`fast-test-cpu-preload.mts`) plus the env pointing it at `<sandboxDir>/cpu.json`; `readCpuMs()` then returns
 * the child's total user + system CPU milliseconds (own + reaped descendants), or null when unavailable: the
 * child never reached `exit` (wall-clock kill), `/proc` is missing, or `getconf CLK_TCK` fails. Every
 * unavailable reason except a missing file is reported on stderr once per reason.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const PRELOAD_PATH = join(dirname(fileURLToPath(import.meta.url)), 'fast-test-cpu-preload.mts')
const CPU_FILE_ENV = 'KOVO_FAST_TEST_CPU_FILE'

export interface FastTestCpuProbe {
  readonly importArgs: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readCpuMs(): number | null
}

const warned = new Set<string>()
function unavailable(reason: string): null {
  if (!warned.has(reason)) {
    warned.add(reason)
    process.stderr.write(`fast-test-cpu: CPU time unavailable: ${reason}\n`)
  }
  return null
}

let clockTicksPerSec: number | null | undefined
function clkTck(): number | null {
  if (clockTicksPerSec !== undefined) return clockTicksPerSec
  try {
    const n = Number(
      execFileSync('getconf', ['CLK_TCK'], { encoding: 'utf8', timeout: 5_000 }).trim(),
    )
    clockTicksPerSec = Number.isFinite(n) && n > 0 ? n : null
    if (clockTicksPerSec === null) unavailable(`getconf CLK_TCK returned ${n}`)
  } catch (err) {
    clockTicksPerSec = null
    unavailable(`getconf CLK_TCK: ${(err as Error).message.split('\n')[0]}`)
  }
  return clockTicksPerSec
}

function parseCpuFile(path: string): number | null {
  let rec: unknown
  try {
    rec = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    return unavailable(`${path}: ${(err as Error).message}`)
  }
  const { selfCpuUs, childCpuTicks } = (rec ?? {}) as {
    selfCpuUs?: unknown
    childCpuTicks?: unknown
  }
  if (typeof selfCpuUs !== 'number' || !Number.isFinite(selfCpuUs))
    return unavailable(`${path}: missing selfCpuUs`)
  if (childCpuTicks === null) return unavailable('/proc/self/stat missing in test child')
  if (typeof childCpuTicks !== 'number' || !Number.isFinite(childCpuTicks))
    return unavailable(`${path}: missing childCpuTicks`)
  const tck = clkTck()
  if (tck === null) return null
  return Math.round(selfCpuUs / 1000 + (childCpuTicks * 1000) / tck)
}

export function fastTestCpuProbe(sandboxDir: string): FastTestCpuProbe {
  const cpuFile = join(sandboxDir, 'cpu.json')
  return {
    importArgs: ['--import', PRELOAD_PATH],
    env: { [CPU_FILE_ENV]: cpuFile },
    readCpuMs: () => (existsSync(cpuFile) ? parseCpuFile(cpuFile) : null),
  }
}
