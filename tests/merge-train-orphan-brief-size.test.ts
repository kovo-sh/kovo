/**
 * Orphan auto-repair briefs stay under the dispatcher's prompt cap even when the merge log carries
 * multi-hundred-KB inventory lines (GATE_FILE_CPU_MS) or very long failure lines.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sweep = await import(
  pathToFileURL(join(ROOT, 'scripts/lib/merge-train-orphan-brief.mts')).href
)
const cli = await import(pathToFileURL(join(ROOT, 'scripts/kovo-dispatch.mjs')).href)

test('a merge log with a huge inventory line and long failure lines yields a brief under the prompt cap', t => {
  const dir = mkdtempSync(join(tmpdir(), 'orphan-brief-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'merge.log')
  const cpu = `GATE_FILE_CPU_MS {${'"tests/x.test.ts":1,'.repeat(20_000)}"tests/y.test.ts":2}`
  const lines = [
    'worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check',
    cpu,
    `  FAIL tests/a.test.ts — ${'detail '.repeat(5_000)}`,
    ...Array.from({ length: 80 }, (_, i) => `line ${i} ${'z'.repeat(2_000)}`),
    'worker-gate: FAIL (12s)',
  ]
  writeFileSync(log, `${lines.join('\n')}\n`)

  const tail: string = sweep.orphanRepairLogTail(log)
  assert.ok(!tail.includes('GATE_FILE_CPU_MS'), 'inventory lines are dropped')
  assert.ok(tail.includes('worker-gate: FAIL (12s)'), 'the end of the log is kept')
  const brief: string = sweep.buildOrphanRepairBrief(
    {
      branch: 'agents/x',
      stream: 'x',
      sha: 'a'.repeat(40),
      status: 'GATE_FAILED',
      reason: 'gate failed',
      logPath: log,
    },
    { tail, kernelFiles: [] },
  )
  assert.ok(
    Buffer.byteLength(brief) < cli.MAX_PROMPT_BYTES,
    `brief is ${Buffer.byteLength(brief)} bytes`,
  )
})

test('an unreadable merge log still yields a short excerpt', () => {
  assert.match(sweep.orphanRepairLogTail('/nonexistent/merge.log'), /merge log unreadable/)
  assert.equal(sweep.orphanRepairLogTail(null), '')
})
