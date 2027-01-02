/**
 * Fake merge-gate shard for sharded-gate tests: the REAL unit pool + gate batch source
 * (`scripts/lib/fast-test-file-stream.mts`, exactly what `run-fast-tests.sh --files-stream` runs) with a stub unit
 * runner that sleeps each file's `FAKE_TIMINGS` ms x `--factor`.
 *
 *   node tests/helpers/fake-stream-shard.ts --token <t> [--head-csv f1,f2] [--factor 1] [--jobs 2]
 *
 * `FAKE_FAIL=<file>` fails that file (a real failure: the pool stops, exit 1); with `FAKE_FAIL_AFTER=<path>` that file
 * settles only once `<path>` exists, so a coordinator write the test waits on happens-before the pool's close. Prints the runner's summary lines
 * (`Fast-test summary`, `GATE_FILE_MS`) and one `UNIT_WALL <ms> <file>` per unit.
 */
import { existsSync, readFileSync } from 'node:fs'
import {
  openGateBatchSource,
  runUnitPool,
  type PoolUnit,
} from '../../scripts/lib/fast-test-file-stream.mts'

interface Result {
  readonly file: string
  readonly ok: boolean
  readonly ms: number
}

const arg = (name: string, fallback: string) => {
  const i = process.argv.indexOf(name)
  return i === -1 ? fallback : (process.argv[i + 1] ?? fallback)
}
const timings = JSON.parse(readFileSync(process.env.FAKE_TIMINGS ?? '', 'utf8')).files as Record<
  string,
  number
>
const factor = Number(arg('--factor', '1'))
const failFile = process.env.FAKE_FAIL ?? ''
const failAfter = process.env.FAKE_FAIL_AFTER ?? ''
const head = arg('--head-csv', '').split(',').filter(Boolean)
const plan = (files: readonly string[]): PoolUnit[] =>
  files.map(f => ({ files: [f], expectedMs: timings[f] ?? 0, affected: false }))
const t0 = Date.now()
const source = await openGateBatchSource({
  token: arg('--token', ''),
  head: plan(head),
  headFiles: head.length,
  plan,
  root: process.cwd(),
  env: process.env,
  write: line => console.log(line),
  waitMs: null,
  hostSlots: () => null,
})
const { results, stopped } = await runUnitPool<PoolUnit, Result>({
  jobs: Number(arg('--jobs', '2')),
  limited: { test: () => false, max: 1 },
  source,
  run: async unit => {
    const file = unit.files[0]
    const ms = Math.round((timings[file] ?? 0) * factor)
    const u0 = Date.now()
    await new Promise(res => setTimeout(res, ms))
    while (file === failFile && failAfter && !existsSync(failAfter))
      await new Promise(res => setTimeout(res, 5))
    console.log(`UNIT_WALL ${Date.now() - u0} ${file}`)
    return { results: [{ file, ok: file !== failFile, ms }], requeue: [] }
  },
  onFailure: { kind: 'settle', after: 'in-flight', settle: async () => false },
})
const passed = results.filter(r => r.ok).length
console.log(
  `Fast-test summary (${((Date.now() - t0) / 1000).toFixed(1)}s): ${passed}/${results.length} files passed, ` +
    `${results.length - passed} failed (${passed}/${results.length} cases passed, 0 unlisted fail, ` +
    '0 quarantined fail, 0 skipped)',
)
console.log(`GATE_FILE_MS ${JSON.stringify(Object.fromEntries(results.map(r => [r.file, r.ms])))}`)
process.exitCode = stopped || passed !== results.length ? 1 : 0
