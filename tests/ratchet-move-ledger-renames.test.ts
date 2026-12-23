// Ledger-recorded file moves (scripts/path-moves.d) keep their base-ratchet allowance: a renamed legacy `.mjs`
// is not a "new" baseline entry, and a renamed file's arbitrary-cap counts carry over, while an unrecorded rename
// (or a copy that keeps the source listed) still fails. Real `check-no-new-mjs` process over a throwaway git repo.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { compareBaselineToBase } from '../scripts/lib/arbitrary-caps-baseline.ts'
import { addedMjsBaselineEntries } from '../scripts/check-no-new-mjs.mts'
import { parseMoveLedger } from '../scripts/lib/path-aliases.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(ROOT, 'scripts', 'check-no-new-mjs.mts')
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
const MOVE = {
  from: 'scripts/old-loop.mjs',
  to: 'scripts/new-loop.mjs',
  wave: 'W5',
  shimExpiresWave: 'W5',
  kind: 'move',
}
const LEDGER = parseMoveLedger({ version: 1, moves: [MOVE] })

test('addedMjsBaselineEntries: a recorded move is conserved; unrecorded or duplicated entries are new', () => {
  const base = ['scripts/old-loop.mjs']
  assert.deepEqual(addedMjsBaselineEntries(base, ['scripts/new-loop.mjs'], LEDGER), [])
  assert.equal(addedMjsBaselineEntries(base, ['scripts/new-loop.mjs']).length, 1)
  assert.equal(
    addedMjsBaselineEntries(base, ['scripts/new-loop.mjs', 'scripts/old-loop.mjs'], LEDGER).length,
    1,
  )
})

test('addedMjsBaselineEntries: a 1->N split consumes its source once; the extra targets are new', () => {
  const base = ['scripts/old-loop.mjs']
  const split = (to: string) => ({ ...MOVE, to, kind: 'split' })
  const ledger = parseMoveLedger({
    version: 1,
    moves: [split('scripts/loop-a.mjs'), split('scripts/loop-b.mjs'), split('scripts/loop-c.mjs')],
  })
  const added = addedMjsBaselineEntries(
    base,
    ['scripts/loop-a.mjs', 'scripts/loop-b.mjs', 'scripts/loop-c.mjs'],
    ledger,
  )
  assert.equal(added.length, 2)
  assert.deepEqual(addedMjsBaselineEntries(base, ['scripts/loop-b.mjs'], ledger), [])
})

test('addedMjsBaselineEntries: two departed sources pay for two targets regardless of order', () => {
  const base = ['scripts/old-a.mjs', 'scripts/old-b.mjs']
  const ledger = parseMoveLedger({
    version: 1,
    moves: [
      { ...MOVE, from: 'scripts/old-a.mjs', to: 'scripts/x.mjs', kind: 'split' },
      { ...MOVE, from: 'scripts/old-a.mjs', to: 'scripts/y.mjs', kind: 'split' },
      { ...MOVE, from: 'scripts/old-b.mjs', to: 'scripts/x.mjs', kind: 'move' },
    ],
  })
  assert.deepEqual(addedMjsBaselineEntries(base, ['scripts/x.mjs', 'scripts/y.mjs'], ledger), [])
  assert.deepEqual(addedMjsBaselineEntries(base, ['scripts/y.mjs', 'scripts/x.mjs'], ledger), [])
})

test('compareBaselineToBase: a recorded move carries its per-rule allowance, never more', () => {
  const doc = (file: string, n: number) => ({
    version: 1 as const,
    scopes: ['src/server', 'scripts'],
    scriptExts: ['mjs'],
    files: { [file]: { 'COUNT-CAP-CONST': n } },
  })
  const base = doc('scripts/old-loop.mjs', 2)
  const moved = doc('scripts/new-loop.mjs', 2)
  const grown = doc('scripts/new-loop.mjs', 3)
  assert.deepEqual(compareBaselineToBase(base, moved, LEDGER), [])
  assert.equal(compareBaselineToBase(base, moved).length, 1)
  assert.deepEqual(compareBaselineToBase(base, grown, LEDGER), [
    'scripts/new-loop.mjs + scripts/old-loop.mjs COUNT-CAP-CONST 2 -> 3',
  ])
})

test('check-no-new-mjs process: a renamed legacy .mjs passes the base ratchet only with a ledger move', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mjs-move-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { env: ENV, stdio: 'pipe' })
  const baseline = (file: string) =>
    writeFileSync(
      join(dir, 'scripts', 'mjs-legacy-baseline.json'),
      JSON.stringify({ version: 1, files: [file] }),
    )
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, 'scripts', 'old-loop.mjs'), 'export {}\n')
  baseline('scripts/old-loop.mjs')
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base')
  renameSync(join(dir, 'scripts', 'old-loop.mjs'), join(dir, 'scripts', 'new-loop.mjs'))
  baseline('scripts/new-loop.mjs')
  const run = () =>
    spawnSync(process.execPath, [SCRIPT, '--root', dir], {
      env: { ...ENV, KOVO_GATE_BASE_REF: 'main' },
      encoding: 'utf8',
    })
  const unrecorded = run()
  assert.equal(unrecorded.status, 1, unrecorded.stderr)
  assert.match(unrecorded.stderr, /scripts\/new-loop\.mjs added to the legacy \.mjs baseline/)
  mkdirSync(join(dir, 'scripts', 'path-moves.d'))
  writeFileSync(
    join(dir, 'scripts', 'path-moves.d', 'rename.json'),
    JSON.stringify({ version: 1, moves: [MOVE] }),
  )
  const recorded = run()
  assert.equal(recorded.status, 0, recorded.stderr)
  assert.match(recorded.stdout, /OK 1 legacy \.mjs file\(s\), 0 new/)
})
