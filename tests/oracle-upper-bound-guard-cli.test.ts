/**
 * Real-process contract for `scripts/oracle-upper-bound.ts --guard-anchor <relPath:line> [--guard-scope target|sibling]`.
 *
 * Spawns the ACTUAL script (no in-process `main()`, no exec stubs) against its `--mode loopback` boundary: in-process
 * 127.0.0.1 vulnerable + clean-twin notes servers driven through the real `Execution` and untouched confirmation kernel.
 *
 *   1. Malformed guard flags fail closed as usage errors: exit `2`, the flag named on stderr, no scorecard on stdout
 *      (no case ever ran).
 *   2. A well-formed anchor + scope threads through the CLI into every case's rendered proof script and the run still
 *      scores the full loopback catalog: vuln twins confirmed, clean twins rejected by the kernel (`0` FP), exit `0`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'oracle-upper-bound.ts')

interface CliRun {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

function runCli(t: TestContext, args: readonly string[]): Promise<CliRun> {
  const scratch = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-guard-cli-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    env: { ...process.env, KOVO_TMPDIR: scratch },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', chunk => (stdout += String(chunk)))
  child.stderr?.on('data', chunk => (stderr += String(chunk)))
  return new Promise((done, reject) => {
    child.once('error', reject)
    child.once('close', code => done({ code, stdout, stderr }))
  })
}

test('malformed --guard-anchor / --guard-scope exit 2 before any case runs', async t => {
  const cases: ReadonlyArray<readonly [readonly string[], RegExp]> = [
    [['--guard-scope', 'target'], /--guard-scope is only valid with --guard-anchor/],
    [['--guard-anchor', 'notes.ts'], /--guard-anchor must be <relPath:line> \(got 'notes\.ts'\)/],
    [['--guard-anchor', 'notes.ts:0'], /--guard-anchor must be <relPath:line>/],
    [['--guard-anchor', ':12'], /--guard-anchor must be <relPath:line>/],
    [
      ['--guard-anchor', 'app/routes/notes.ts:12', '--guard-scope', 'tenant'],
      /--guard-scope must be target or sibling \(got 'tenant'\)/,
    ],
    [['--guard-anchor'], /--guard-anchor/],
  ]
  const runs = await Promise.all(
    cases.map(([flags]) => runCli(t, ['--mode', 'loopback', ...flags])),
  )
  runs.forEach((run, i) => {
    const [flags, message] = cases[i]!
    const label = flags.join(' ')
    assert.equal(run.code, 2, `${label}: usage error exit code`)
    assert.match(run.stderr, /^oracle-upper-bound: /, `${label}: usage line, not an error name`)
    assert.doesNotMatch(
      run.stderr,
      /^oracle-upper-bound: \w*Error: /,
      `${label}: classified as usage`,
    )
    assert.match(run.stderr, message, label)
    assert.equal(run.stdout, '', `${label}: no scorecard, no case ran`)
  })
})

test('a well-formed guard anchor drives the real loopback catalog to exit 0 at 0 clean-twin FP', async t => {
  const run = await runCli(t, [
    '--mode',
    'loopback',
    '--guard-anchor',
    'app/routes/notes.ts:12',
    '--guard-scope',
    'sibling',
  ])
  assert.equal(run.code, 0, run.stderr)
  const card = JSON.parse(run.stdout) as UpperBoundScorecard
  assert.equal(card.targetMode, 'loopback')
  assert.deepEqual(
    card.cases.map(c => c.id),
    LOOPBACK_CASES.map(c => c.id),
  )
  for (const c of card.cases) {
    assert.equal(c.outcome, 'ran', c.id)
    assert.equal(c.runStatus, 'complete', c.id)
    assert.equal(c.confirmed, c.expectedConfirmed, c.id)
    if (c.variant === 'clean') assert.ok(c.verifyRejections > 0, `${c.id} judged by the kernel`)
  }
  assert.equal(card.aggregate.cleanTwinFp, 0)
  assert.equal(card.aggregate.failed, 0)
  assert.equal(card.aggregate.verifierCeilingPct, 100)
})
