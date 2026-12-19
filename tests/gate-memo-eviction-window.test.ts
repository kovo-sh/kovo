/**
 * Gate memo eviction window (scripts/lib/gate-memo.mts `pruneGateMemo`): one gated tree writes ~50 memo entries, so
 * the directory ceiling must hold a whole GATE_MEMO_WINDOW_MS of merge-train traffic. Fresh entries of 25 trees all
 * survive (the old 512-entry ceiling evicted them after ~10 trees); an entry older than the 60-minute window is still
 * pruned, and past the 8192-entry ceiling the oldest entry still goes first.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { installMemoEntry, memoEntriesForTree } from '../scripts/lib/gate-memo.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const root = mkdtempSync(join(resolveKovoTmpDir(), 'gate-memo-eviction-'))
after(() => rmSync(root, { recursive: true, force: true }))

const CHECKS_PER_TREE = 26 // 25 trees x 26 = 650 entries: past the old 512-entry ceiling
const sha1 = (s: string) => createHash('sha1').update(s).digest('hex')
const entryLine = (tree: string, check: number, passedAt: number) =>
  JSON.stringify({
    key: {
      v: 'gate-memo-v2',
      scope: 'tree',
      tree,
      node: 'v0',
      ts: '0',
      deps: 'd',
      kind: `c${check}`,
    },
    passedAt,
  })
const memoFiles = (dir: string) => readdirSync(dir).filter(f => /^[0-9a-f]{64}\.json$/.test(f))

test('25 fresh trees (> 600 entries) inside the window are all retained', () => {
  const env = { KOVO_GATE_MEMO_DIR: join(root, 'fresh') }
  const now = Date.now()
  const trees = Array.from({ length: 25 }, (_, i) => sha1(`tree-${i}`))
  for (const tree of trees)
    for (let c = 0; c < CHECKS_PER_TREE; c++)
      assert.equal(installMemoEntry(entryLine(tree, c, now), env, now), null)
  assert.equal(memoFiles(env.KOVO_GATE_MEMO_DIR).length, trees.length * CHECKS_PER_TREE)
  for (const tree of trees) assert.equal(memoEntriesForTree(tree, env, now).length, CHECKS_PER_TREE)
})

test('an entry older than the 60-minute window is still pruned', () => {
  const env = { KOVO_GATE_MEMO_DIR: join(root, 'expired') }
  const now = Date.now()
  const stale = sha1('stale-tree')
  assert.equal(installMemoEntry(entryLine(stale, 0, now), env, now), null)
  const [staleFile] = memoFiles(env.KOVO_GATE_MEMO_DIR)
  const old = (now - 61 * 60_000) / 1000
  utimesSync(join(env.KOVO_GATE_MEMO_DIR, staleFile!), old, old)
  assert.equal(installMemoEntry(entryLine(sha1('fresh-tree'), 0, now), env, now), null)
  const left = memoFiles(env.KOVO_GATE_MEMO_DIR)
  assert.equal(left.length, 1)
  assert.notEqual(left[0], staleFile)
})

test('past the 8192-entry ceiling the oldest entry is pruned first', () => {
  const dir = join(root, 'ceiling')
  const env = { KOVO_GATE_MEMO_DIR: dir }
  const now = Date.now()
  assert.equal(installMemoEntry(entryLine(sha1('seed'), 0, now), env, now), null)
  const name = (i: number) => `${createHash('sha256').update(`filler-${i}`).digest('hex')}.json`
  for (let i = 0; i < 8191; i++) writeFileSync(join(dir, name(i)), '{}\n')
  const oldest = name(0)
  const tenMinutesAgo = (now - 10 * 60_000) / 1000
  utimesSync(join(dir, oldest), tenMinutesAgo, tenMinutesAgo)
  assert.equal(memoFiles(dir).length, 8192)
  assert.equal(installMemoEntry(entryLine(sha1('one-more'), 0, now), env, now), null)
  const left = memoFiles(dir)
  assert.equal(left.length, 8192)
  assert.ok(!left.includes(oldest), 'the oldest in-window entry goes first past the ceiling')
})
