/**
 * Per-test-file CPU time for `scripts/run-fast-tests.sh` (producer of the `GATE_FILE_CPU_MS` line that
 * `scripts/fleet-cpu-profile.mts` pairs with `GATE_FILE_MS` to classify slow tests as stuck-loop / host-overload).
 *
 * `fastTestCpuProbe(sandboxDir)` gives one isolated test child the `--import` preload
 * (`fast-test-cpu-preload.mts`) plus the env pointing it at `<sandboxDir>/cpu.json`; `readCpuMs()` then returns
 * the child's total user + system CPU milliseconds (own + reaped descendants), or null when unavailable: the
 * child never reached `exit` (wall-clock kill), or could not read the CPU time of its children. Every
 * unavailable reason except a missing file is reported on stderr once per reason.
 */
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

function parseCpuFile(path: string): number | null {
  let rec: unknown
  try {
    rec = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    return unavailable(`${path}: ${(err as Error).message}`)
  }
  const { selfCpuUs, childCpuMs, childCpuError } = (rec ?? {}) as {
    selfCpuUs?: unknown
    childCpuMs?: unknown
    childCpuError?: unknown
  }
  if (typeof selfCpuUs !== 'number' || !Number.isFinite(selfCpuUs))
    return unavailable(`${path}: missing selfCpuUs`)
  if (typeof childCpuError === 'string') return unavailable(`in the test child: ${childCpuError}`)
  if (typeof childCpuMs !== 'number' || !Number.isFinite(childCpuMs))
    return unavailable(`${path}: missing childCpuMs`)
  return Math.round(selfCpuUs / 1000 + childCpuMs)
}

export function fastTestCpuProbe(sandboxDir: string): FastTestCpuProbe {
  const cpuFile = join(sandboxDir, 'cpu.json')
  return {
    importArgs: ['--import', PRELOAD_PATH],
    env: { [CPU_FILE_ENV]: cpuFile },
    readCpuMs: () => (existsSync(cpuFile) ? parseCpuFile(cpuFile) : null),
  }
}
