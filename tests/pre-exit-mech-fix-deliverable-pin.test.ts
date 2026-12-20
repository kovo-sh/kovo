import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  deliverablePinnedPaths,
  preExitMechanicalLines,
  runPreExitMechanicalFixer,
} from '../scripts/lib/pre-exit-mechanical-fixer.mts'

const brief = (manifest: object): string =>
  ['# job', '', '## Deliverable Check', '', '```json', JSON.stringify(manifest), '```', ''].join(
    '\n',
  )

function repo(): { wt: string; base: string } {
  const wt = mkdtempSync(join(tmpdir(), 'pre-exit-pin-'))
  const g = (...args: string[]) =>
    execFileSync('git', ['-C', wt, ...args], { encoding: 'utf8' }).trim()
  g('init', '-q', '-b', 'main')
  g('config', 'user.email', 't@example.invalid')
  g('config', 'user.name', 't')
  writeFileSync(join(wt, 'README.md'), 'x\n')
  g('add', '.')
  g('commit', '-q', '-m', 'base')
  const base = g('rev-parse', 'HEAD')
  execFileSync('mkdir', ['-p', join(wt, 'tests')])
  writeFileSync(join(wt, 'tests/zq9-pinned-map.test.ts'), 'export {}\n')
  writeFileSync(join(wt, 'tests/zq9-free-map.test.ts'), 'export {}\n')
  g('add', '.')
  g('commit', '-q', '-m', 'work')
  return { wt, base }
}

test('a brief-pinned ticket-prefixed test is reported, an unpinned one is still renamed', () => {
  const { wt, base } = repo()
  try {
    const pinned = deliverablePinnedPaths(
      brief({ must_exist: [{ kind: 'file', path: 'tests/zq9-pinned-map.test.ts' }] }),
    )
    const r = runPreExitMechanicalFixer({ worktree: wt, base, pinned })
    const renames = r.actions.filter(a => a.kind === 'test_renamed' || a.kind === 'test_rename_needed')
    assert.deepEqual(
      renames.map(a => ({ kind: a.kind, from: a.from, to: a.to })),
      [
        { kind: 'test_renamed', from: 'tests/zq9-free-map.test.ts', to: 'tests/free-map.test.ts' },
        {
          kind: 'test_rename_needed',
          from: 'tests/zq9-pinned-map.test.ts',
          to: 'tests/pinned-map.test.ts',
        },
      ].sort((a, b) => (a.from < b.from ? -1 : 1)),
    )
    const needed = renames.find(a => a.kind === 'test_rename_needed')
    assert.equal(needed?.kind === 'test_rename_needed' && needed.reason, "pinned by the brief's Deliverable Check")
    assert.ok(existsSync(join(wt, 'tests/zq9-pinned-map.test.ts')))
    assert.ok(!existsSync(join(wt, 'tests/pinned-map.test.ts')))
    assert.ok(existsSync(join(wt, 'tests/free-map.test.ts')))
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

test('exit_commands argv arguments pin files (resolved against cwd); no manifest pins nothing', () => {
  const pinned = deliverablePinnedPaths(
    brief({
      exit_commands: [{ id: 't', cmd: ['node', '--test', 'zq9-pinned-map.test.ts'], cwd: 'tests' }],
    }),
  )
  assert.ok(pinned.has('tests/zq9-pinned-map.test.ts'))
  assert.equal(deliverablePinnedPaths('# no manifest\n').size, 0)
  const { wt, base } = repo()
  try {
    const lines = preExitMechanicalLines(wt, base, pinned)
    assert.ok(
      lines.some(l =>
        l.includes('action=test_rename_needed from=tests/zq9-pinned-map.test.ts'),
      ),
      lines.join('\n'),
    )
    assert.ok(lines.some(l => l.includes('action=test_renamed from=tests/zq9-free-map.test.ts')))
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})
