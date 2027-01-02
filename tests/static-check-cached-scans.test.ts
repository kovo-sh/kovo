/**
 * `scripts/check-exhaustive.ts` and `scripts/check-handle-teardown.ts` scan through the per-file findings cache: an
 * unchanged file is served from it, a changed one is scanned again, and a violation is reported on a cached run too.
 * Every fixture text holds a fresh id, so its first scan always misses the machine's shared store.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runExhaustiveCheck } from '../scripts/check-exhaustive.ts'
import { evaluateHandleTeardown } from '../scripts/check-handle-teardown.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'

function tree(t: TestContext): (rel: string, text: string) => string {
  const root = mkdtempSync(join(tmpdir(), 'cached-scans-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return (rel, text) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${text}// ${randomUUID()}\n`)
    return root
  }
}

test('check-exhaustive: cached violation, re-scan of a changed file, and of every file when a union changes', async t => {
  const put = tree(t)
  const partial = "export const f = (s: string) => { switch (s) { case 'on': return 1; case 'off': return 0 } }\n"
  put('src/clean.ts', 'export const x = 1\n')
  const rootDir = put('src/bad.ts', partial)
  const check = (...members: string[]) =>
    cacheDelta(() =>
      runExhaustiveCheck({ rootDir, unions: [{ name: 'Power', sourceFile: 'src/power.ts', members }] }),
    )

  const first = await check('on', 'off', 'idle')
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(first.result.violations.map(v => [v.file, v.missingMembers]), [['src/bad.ts', ['idle']]])
  const second = await check('on', 'off', 'idle')
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.violations, first.result.violations)

  put('src/clean.ts', partial)
  const edited = await check('on', 'off', 'idle')
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(edited.result.violations.map(v => v.file), ['src/bad.ts', 'src/clean.ts'])

  const wider = await check('on', 'off', 'idle', 'broken')
  assert.deepEqual([wider.hits, wider.misses], [0, 2])
  assert.deepEqual(wider.result.violations[0]!.missingMembers, ['idle', 'broken'])
})

test('check-handle-teardown: cached violation, re-scan of a changed file, baseline read fresh', async t => {
  const put = tree(t)
  const leak = 'setInterval(() => {}, 1000)\n'
  put('tests/clean.ts', 'export const x = 1\n')
  const rootDir = put('tests/leak.ts', leak)
  const check = (timers: Record<string, number>) =>
    cacheDelta(() =>
      evaluateHandleTeardown(rootDir, { 'HT-SERVER': {}, 'HT-SPAWN': {}, 'HT-TIMER': timers }, EMPTY_MOVE_LEDGER),
    )

  const first = await check({})
  assert.deepEqual([first.hits, first.misses], [0, 2])
  assert.deepEqual(first.result.violations.map(v => v.lines), [['tests/leak.ts:1  setInterval(() => {}, 1000)']])
  const second = await check({})
  assert.deepEqual([second.hits, second.misses], [2, 0])
  assert.deepEqual(second.result.violations, first.result.violations)
  assert.equal((await check({ 'tests/leak.ts': 1 })).result.ok, true)

  put('tests/clean.ts', leak)
  const edited = await check({})
  assert.deepEqual([edited.hits, edited.misses], [1, 1])
  assert.deepEqual(edited.result.violations.map(v => v.group), [['tests/clean.ts'], ['tests/leak.ts']])
})
