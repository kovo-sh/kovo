/**
 * The deliverable checker's exit commands (`localCommandRunner` on real children; the CLI around it is spawned in
 * cutover-exit-commands-and-override.test.ts): a bare `node` runs on the checker's own node binary, not the first
 * `node` on PATH, and a failed `node --test` run keeps the failing test's name, file and expected/actual values in the
 * one-line DELIVERABLE_EXIT_COMMAND_FAILED report.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  type ExitCommandRule,
  formatDeliverableFailure,
  localCommandRunner,
} from '../scripts/lib/cutover-manifest-check.mts'
import { exitCommandOutputReport } from '../scripts/lib/exit-command-report.mts'

const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-manifest-check-')))
after(() => rmSync(root, { recursive: true, force: true }))

/** A PATH whose first `node` is an impostor that always exits 97. */
const shimDir = join(root, 'shim')
mkdirSync(shimDir)
writeFileSync(join(shimDir, 'node'), '#!/bin/sh\necho impostor node\nexit 97\n')
chmodSync(join(shimDir, 'node'), 0o755)

/** The failure line of `cmd` run with the impostor first on PATH; null = the rule holds. */
function run(cmd: ExitCommandRule['cmd'], stdout: ExitCommandRule['stdout'] = { kind: 'any' }) {
  const { PATH, NODE_TEST_CONTEXT } = process.env
  process.env.PATH = `${shimDir}${delimiter}${PATH ?? ''}`
  // A parent `node --test` context would make the nested test run report into it.
  delete process.env.NODE_TEST_CONTEXT
  try {
    const f = localCommandRunner({ id: 'r', cmd, expectExit: 0, stdout, cwd: '.' }, root)
    return f === null ? null : formatDeliverableFailure(f)
  } finally {
    process.env.PATH = PATH
    if (NODE_TEST_CONTEXT !== undefined) process.env.NODE_TEST_CONTEXT = NODE_TEST_CONTEXT
  }
}

describe('deliverable exit commands', () => {
  it('runs a bare `node` on process.execPath, not the first node on PATH', () => {
    const isOurs = `process.execPath === ${JSON.stringify(process.execPath)}`
    assert.equal(
      run(['node', '-e', `console.log(${isOurs})`], { kind: 'match', pattern: '^true\\s*$' }),
      null,
    )
  })

  it('leaves every other executable to PATH', () => {
    assert.match(run(['env', 'node', '-e', '0']) ?? '', /exit 97 \(want 0\).*impostor node/)
  })

  for (const reporter of ['spec', 'tap']) {
    it(`reports the failing test, its file and both values on one line (${reporter})`, () => {
      const passing = Array.from({ length: 60 }, (_, i) => `test('passes ${i}', () => {})`)
      writeFileSync(
        join(root, 'sample.test.mjs'),
        [
          "import assert from 'node:assert/strict'",
          "import { test } from 'node:test'",
          "test('totals the cart', () => assert.equal('got-41', 'want-42'))",
          ...passing,
        ].join('\n'),
      )
      const line = run(['node', '--test', `--test-reporter=${reporter}`, 'sample.test.mjs']) ?? ''
      assert.match(line, /^DELIVERABLE_EXIT_COMMAND_FAILED /)
      assert.equal(line.split('\n').length, 1)
      for (const want of ['totals the cart', 'got-41', 'want-42', 'lines omitted'])
        assert.ok(line.includes(want), `missing ${want}: ${line}`)
      // The file with a line number: the command itself already names the bare file.
      assert.match(line, /sample\.test\.mjs:3:\d+/)
    })
  }
})

describe('exitCommandOutputReport', () => {
  const noise = (n: number) => Array.from({ length: n }, (_, i) => `line ${i}`)
  it('reports short output whole, and no output as "-"', () => {
    assert.equal(exitCommandOutputReport('a\n\n  b\n'), 'a | b')
    assert.equal(exitCommandOutputReport(''), '-')
    assert.equal(exitCommandOutputReport(null), '-')
  })
  it('keeps failure lines from before the tail and counts what it drops', () => {
    const parts = exitCommandOutputReport(
      [...noise(5), 'not ok 7 - early failure', ...noise(40)].join('\n'),
    ).split(' | ')
    assert.deepEqual(parts.slice(0, 3), [
      '[5 lines omitted]',
      'not ok 7 - early failure',
      '[10 lines omitted]',
    ])
    assert.deepEqual(parts.slice(3), noise(40).slice(10))
  })
})
