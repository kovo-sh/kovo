import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'

import { detectStructuralGuards } from '../scripts/lib/repeat-hit-adt-gate.mts'

const astGateFiles = (files: string[]): readonly string[] =>
  detectStructuralGuards({ commits: [], files, addedLines: [] }).find(g => g.kind === 'ast_gate')
    ?.files ?? []

test('static-invariants plugin satisfies the ast_gate guard', () => {
  assert.deepEqual(astGateFiles(['scripts/static-invariants/my-new-rule.mts']), [
    'scripts/static-invariants/my-new-rule.mts',
  ])
})

test('legacy scripts/check-*.ts|mts still match', () => {
  assert.deepEqual(astGateFiles(['scripts/check-foo.ts', 'scripts/check-bar.mts']), [
    'scripts/check-bar.mts',
    'scripts/check-foo.ts',
  ])
})

test('unrelated scripts files do not satisfy the gate', () => {
  assert.deepEqual(
    astGateFiles([
      'scripts/lib/helper.mts',
      'scripts/run-static-checks.ts',
      'scripts/static-invariants/fixtures/bad.mts',
      'scripts/static-invariants/notes.md',
    ]),
    [],
  )
})

test('CLI end to end: repeat-hit fix passes with a static-invariants plugin', () => {
  const script = resolve(import.meta.dirname, '../scripts/lib/repeat-hit-adt-gate.mts')
  const repo = mkdtempSync(join(tmpdir(), 'rh-gate-'))
  try {
    const git = (...a: string[]) =>
      execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], { cwd: repo })
    const commit = (file: string, body: string, msg: string) => {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      writeFileSync(join(repo, file), body)
      git('add', '-A')
      git('commit', '-q', '-m', msg)
    }
    git('init', '-q')
    const k = 'src/server/kernel/x.ts'
    commit(k, 'a\n', 'init')
    commit(k, 'b\n', 'fix(k): one')
    commit(k, 'c\n', 'fix(k): two')
    git('tag', 'base')
    commit(k, 'd\n', 'fix(k): three')
    git('tag', 'unguarded')
    commit('scripts/static-invariants/my-new-rule.mts', 'export const invariant = 1\n', 'chore: rule')
    const run = (head: string) =>
      spawnSync(process.execPath, [script, '--base', 'base', '--head', head, '--json'], {
        cwd: repo,
        encoding: 'utf8',
      })
    assert.equal(run('unguarded').status, 1)
    const ok = run('HEAD')
    assert.equal(ok.status, 0, ok.stderr + ok.stdout)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})
