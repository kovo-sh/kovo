/**
 * The answer of a repro is its last stdout line. A line on stderr (a Node warning, say) that arrives after the answer
 * must not hide it, and an answer printed on stderr is none. Real scripts through the production runner.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runProcess } from '../scripts/lib/kernel-review-dispatch-process.mts'
import { gateRepros, runRepro } from '../scripts/lib/kernel-review-repro-gate.mts'
import { parseVerdict } from '../scripts/lib/kernel-review-verdict.mts'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'repro-stdout-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `first`, then `second` once the reader has surely taken the first chunk. */
const inOrder = (first: string, second: string): string =>
  `${first}\nsetTimeout(() => { ${second} }, 150)\n`

function run(t: TestContext, source: string) {
  const dir = tempDir(t)
  const script = join(dir, 'repro.mjs')
  writeFileSync(script, source)
  return runRepro(runProcess, script, dir, process.env)
}

const WARNING = "console.error('(node:1) Warning: something is deprecated')"

for (const [confirmed, kind] of [
  [true, 'confirmed'],
  [false, 'refuted'],
] as const) {
  const says = `console.log('{"confirmed":${confirmed}}')`

  test(`confirmed=${confirmed} on stdout counts although a stderr line follows it`, async t => {
    assert.deepEqual(await run(t, inOrder(says, WARNING)), { kind })
  })

  test(`confirmed=${confirmed} printed only on stderr does not count`, async t => {
    const got = await run(t, `console.error('{"confirmed":${confirmed}}')`)
    assert.equal(got.kind, 'failed')
  })

  test(`confirmed=${confirmed} followed by another stdout line is a failed run`, async t => {
    const got = await run(t, inOrder(says, "console.log('done')"))
    assert.equal(got.kind, 'failed')
    assert.match(got.kind === 'failed' ? got.detail : '', /last stdout line is not .*done/)
  })
}

test('the joined text for messages still holds both streams', async t => {
  const dir = tempDir(t)
  const script = join(dir, 'both.mjs')
  writeFileSync(script, inOrder("console.log('to stdout')", "console.error('to stderr')"))
  const r = await runProcess(process.execPath, [script], { cwd: dir, timeoutMs: 20_000 })
  assert.equal(r.output, 'to stdout\nto stderr\n')
  assert.equal(r.stdout, 'to stdout\n')
})

test('a proven finding stays blocking when its script also warns on stderr', async t => {
  const dir = tempDir(t)
  const [repo, logDir] = [join(dir, 'repo'), join(dir, 'logs')]
  for (const d of [repo, logDir]) mkdirSync(d)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q')
  git('commit', '-q', '--no-verify', '--allow-empty', '-m', 'base')
  const reproScript = inOrder(`console.log('{"confirmed":true}')`, WARNING)
  const claim = { file: 'new.ts', summary: 's', classification: 'new_oracle_fp' }
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [{ ...claim, reproScript }],
    }),
  })
  assert.ok(parsed)
  const { verdict } = await gateRepros(parsed, {
    run: runProcess,
    worktree: repo,
    base: git('rev-parse', 'HEAD'),
    logDir,
    round: 1,
    env: process.env,
    gitTimeoutMs: 60_000,
  })
  assert.equal(verdict.advisories.length, 0)
  assert.equal(verdict.findings[0]?.provenance.kind, 'repro_verified')
})
