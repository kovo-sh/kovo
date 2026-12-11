/**
 * Run a script's exported `main(argv)` in-process with `console.log` / `console.error` captured,
 * returning a `spawnSync`-shaped `{ status, stdout, stderr }`. Keeps CLI-contract assertions
 * identical while skipping a cold node + TS-strip subprocess; every script keeps >= 1 real-process
 * spawn test elsewhere (script-tests-real-process rule).
 */
import { format } from 'node:util'

export interface CliMainResult {
  readonly status: number
  readonly stdout: string
  readonly stderr: string
}

export async function runCliMain(
  main: (argv: readonly string[]) => Promise<number>,
  argv: readonly string[],
): Promise<CliMainResult> {
  const out: string[] = []
  const err: string[] = []
  const { log, error } = console
  console.log = (...a: unknown[]) => void out.push(`${format(...a)}\n`)
  console.error = (...a: unknown[]) => void err.push(`${format(...a)}\n`)
  try {
    const status = await main(argv)
    return { status, stdout: out.join(''), stderr: err.join('') }
  } finally {
    console.log = log
    console.error = error
  }
}
