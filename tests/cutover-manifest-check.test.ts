/**
 * The deliverable checker's exit commands (scripts/check-cutover-manifest.mts, real processes): a bare `node` runs on
 * the checker's own node binary, not the first `node` on PATH, and a failed `node --test` run keeps the failing test's
 * name, file and expected/actual values in the one-line DELIVERABLE_EXIT_COMMAND_FAILED report.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { exitCommandOutputReport } from '../scripts/lib/exit-command-report.mts'

const CHECKER = fileURLToPath(new URL('../scripts/check-cutover-manifest.mts', import.meta.url))
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-manifest-check-')))
after(() => rmSync(root, { recursive: true, force: true }))

/** A PATH whose first `node` is an impostor that always exits 97. */
const shimDir = join(root, 'shim')
mkdirSync(shimDir)
writeFileSync(join(shimDir, 'node'), '#!/bin/sh\necho impostor node\nexit 97\n')
chmodSync(join(shimDir, 'node'), 0o755)

function check(rule: object) {
  const b64 = Buffer.from(JSON.stringify({ exit_commands: [rule] }), 'utf8').toString('base64')
  // A parent `node --test` context would make the nested test run report into it.
  const { NODE_TEST_CONTEXT: _parent, ...env } = process.env
  return spawnSync(process.execPath, [CHECKER, '--manifest-b64', b64, '--repo', root], {
    encoding: 'utf8',
    env: { ...env, PATH: `${shimDir}${delimiter}${env.PATH ?? ''}` },
  })
}

describe('deliverable exit commands', () => {
  it('runs a bare `node` on process.execPath, not the first node on PATH', () => {
    const r = check({
      id: 'runtime',
      cmd: ['node', '-e', 'console.log(JSON.stringify(process.execPath))'],
      must_match_stdout: `^${RegExp.escape(JSON.stringify(process.execPath))}\\s*$`,
    })
    assert.equal(r.status, 0, r.stderr)
  })

  it('leaves every other executable to PATH', () => {
    const r = check({ id: 'env', cmd: ['env', 'node', '-e', '0'] })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /exit 97 \(want 0\).*impostor node/)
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
      const r = check({
        id: 'suite',
        cmd: ['node', '--test', `--test-reporter=${reporter}`, 'sample.test.mjs'],
      })
      assert.equal(r.status, 1)
      const line = r.stderr.split('\n').find(l => l.includes('DELIVERABLE_EXIT_COMMAND_FAILED'))
      assert.ok(line, r.stderr)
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
