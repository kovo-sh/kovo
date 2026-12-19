/**
 * Rung-1 real-process test for the handle-leak detector preload (`scripts/lib/leak-detector-preload.ts`)
 * wired through `buildHermeticNodeTestArgs` (`scripts/runtime-profile.ts`).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildHermeticNodeTestArgs,
  LEAK_DETECTOR_PRELOAD_PATH,
} from '../scripts/runtime-profile.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  'fixtures',
  'leak-detector',
  'leaky.ts',
)
const FIXTURE_LINES = readFileSync(FIXTURE, 'utf8').split('\n')

function leakLine(kind: string): number {
  const idx = FIXTURE_LINES.findIndex(l => l.includes(`// LEAK:${kind}`))
  assert.ok(idx >= 0, `fixture marker for ${kind}`)
  return idx + 1
}

interface Run {
  code: number | null
  output: string
  ms: number
}

function runFixture(leakCase: string, mode: string, extra: readonly string[] = []): Promise<Run> {
  // Parent env decides whether the preload is wired; the child mode rides KOVO_LEAK_DETECT.
  const args = buildHermeticNodeTestArgs(FIXTURE, extra)
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k !== 'NODE_TEST_CONTEXT'),
  )
  const t0 = Date.now()
  return new Promise(res => {
    execFile(
      process.execPath,
      args,
      { env: { ...env, KOVO_LEAK_DETECT: mode, LEAKY_CASE: leakCase }, timeout: 10_000 },
      (err, stdout, stderr) => {
        const code = err ? (typeof err.code === 'number' ? err.code : null) : 0
        res({ code, output: `${stdout}\n${stderr}`, ms: Date.now() - t0 })
      },
    )
  })
}

test('buildHermeticNodeTestArgs wires the leak preload unless KOVO_LEAK_DETECT=off', t => {
  const prev = process.env.KOVO_LEAK_DETECT
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_LEAK_DETECT
    else process.env.KOVO_LEAK_DETECT = prev
  })
  delete process.env.KOVO_LEAK_DETECT
  const args = buildHermeticNodeTestArgs('tests/x.test.ts')
  assert.equal(args[args.indexOf('--import') + 1], LEAK_DETECTOR_PRELOAD_PATH)
  process.env.KOVO_LEAK_DETECT = 'off'
  assert.ok(!buildHermeticNodeTestArgs('tests/x.test.ts').includes(LEAK_DETECTOR_PRELOAD_PATH))
})

test('enforce mode fails each leaked handle fast and names its creation site; clean passes', async () => {
  const leakCases = ['server', 'interval', 'child'] as const
  const [clean, ...leaks] = await Promise.all([
    runFixture('clean', 'enforce'),
    ...leakCases.map(c => runFixture(c, 'enforce')),
  ])
  assert.equal(clean!.code, 0, clean!.output)
  assert.doesNotMatch(clean!.output, /LeakError/)
  leakCases.forEach((kind, i) => {
    const run = leaks[i]!
    assert.equal(run.code, 1, `${kind}: ${run.output}`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'leak-enforce-exit',
      ms: run.ms,
      budgetMs: 3000,
    })
    assert.match(run.output, /LeakError/)
    assert.ok(
      run.output.includes(`${kind} @ tests/fixtures/leak-detector/leaky.ts:${leakLine(kind)}`),
      `${kind} site missing:\n${run.output}`,
    )
  })
})

test('report mode prints the leak without failing the run', async () => {
  // Report mode never tears handles down, so exit relies on --test-force-exit (as run-fast-tests passes).
  const run = await runFixture('interval', 'report', ['--test-force-exit'])
  assert.equal(run.code, 0, run.output)
  assert.match(
    run.output,
    /\[leak-detector\] report: .*\n\s+interval @ tests\/fixtures\/leak-detector\/leaky\.ts:\d+/,
  )
})
