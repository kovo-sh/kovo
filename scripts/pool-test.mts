#!/usr/bin/env node
/**
 * pool-test: `node --test <args...>` placed on the compute pool, for the test commands kernel-review / author session
 * prompts hand to the model (kernel-parity-pin, path-parity, the fn-fp fuzzer). Off a pool node it runs through
 * `pool-exec.mjs --job merge-train-check` (which honours `local.disabled` in compute-pool.json, ships the dirty tree
 * incl. untracked files, and exits with the exact test exit code); on a placed pool node (`KOVO_POOL_REMOTE=1`, the
 * pool-exec remote prelude) it is already off the coordinator devbox and runs `node --test` in place.
 *
 * Usage: node scripts/pool-test.mts <node --test args...>
 */
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const POOL_EXEC = join(dirname(fileURLToPath(import.meta.url)), 'pool-exec.mjs')
const POOL_TEST_JOB_KIND = 'merge-train-check'
/** The command line session prompts show for `node --test <files>`. */
export const poolTestCommand = (args: readonly string[]): string =>
  `node scripts/pool-test.mts ${args.join(' ')}`

/** The `node` argv running `node --test testArgs` from a process with `env`. */
type Env = Record<string, string | undefined>

function poolTestArgv(testArgs: readonly string[], env: Env): string[] {
  if (env.KOVO_POOL_REMOTE === '1') return ['--test', ...testArgs]
  return [
    POOL_EXEC,
    '--job',
    POOL_TEST_JOB_KIND,
    '--caller',
    'pool-test',
    '--',
    'node',
    '--test',
    ...testArgs,
  ]
}

function main(argv: readonly string[], env: Env): number {
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    process.stderr.write('Usage: node scripts/pool-test.mts <node --test args...>\n')
    return argv.length === 0 ? 2 : 0
  }
  const r = spawnSync(process.execPath, poolTestArgv(argv, env), { stdio: 'inherit', env })
  if (r.error) process.stderr.write(`[pool-test] spawn failed: ${r.error.message}\n`)
  if (r.signal) process.stderr.write(`[pool-test] killed by ${r.signal}\n`)
  return r.status ?? 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exitCode = main(process.argv.slice(2), process.env)
}
