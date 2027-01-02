/**
 * `--import` preload of a small run of a real kernel fuzzer CLI (`small-fuzz-run.ts`): the script, its argv, its libraries
 * and the kernel stay this checkout's own files. Two things differ from a gate run:
 *  - the CPU count a pool is sized from is 4, so `clean-twin-worker-pool.mts` starts 2 threads, not up to 8: each one loads
 *    and warms the whole kernel graph (about 2 CPU-s), which a small run never earns back;
 *  - with `KOVO_TEST_FUZZ_CORPUS_DIR` set, reads of the parity corpus directory go to that directory.
 */
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import os from 'node:os'
import { join, relative, resolve, sep } from 'node:path'

os.availableParallelism = () => 4

const small = process.env.KOVO_TEST_FUZZ_CORPUS_DIR
if (small !== undefined) {
  const corpus = resolve(import.meta.dirname, '../parity/corpus')
  const redirected = path => {
    if (typeof path !== 'string') return path
    const at = resolve(path)
    return at === corpus || at.startsWith(corpus + sep) ? join(small, relative(corpus, at)) : path
  }
  const { readdirSync, readFileSync } = fs
  fs.readdirSync = (path, ...rest) => readdirSync(redirected(path), ...rest)
  fs.readFileSync = (path, ...rest) => readFileSync(redirected(path), ...rest)
}
syncBuiltinESMExports()
