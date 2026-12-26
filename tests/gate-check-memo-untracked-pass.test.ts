/**
 * QA bug-hunt ad41959a0: the gate check memo is keyed on HEAD^{tree}, so a PASS produced while an untracked,
 * non-ignored file exists (a file the committed tree lacks) must never be recorded or reused. The real
 * `gate-check-memo.mts` CLI (`main`, run in-process) skips the memo on both its `pass` and `hits` paths
 * (`GATE_MEMO_SKIPPED reason=untracked n=<count>`), while an untracked file matched by .gitignore still lets the memo
 * record and hit.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { main } from '../scripts/lib/gate-check-memo.mts'
import { installMemoEntry, memoEntriesForTree } from '../scripts/lib/gate-memo.mts'
import { fastImportRepo, fixtureCommit } from './helpers/git-fixture-template.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const parent = join(homedir(), '.cache', 'kovo', 'tmp')
mkdirSync(parent, { recursive: true })
const root = realpathSync(mkdtempSync(join(parent, 'gate-memo-untracked-')))
after(() => rmSync(root, { recursive: true, force: true }))

const STREAM = `${fixtureCommit(
  'main',
  'base',
  {
    '.gitignore': 'node_modules/\nscratch.log\n',
    'scripts/check-pure.mts': "import './lib/walk.mts'\nconsole.log('ok')\n",
    'scripts/lib/walk.mts': 'export const walk = 1\n',
  },
  { mark: 1 },
)}done\n`
const repo = fastImportRepo(STREAM, join(root, 'repo')).repo
const write = (rel: string, text: string) => {
  mkdirSync(join(repo, rel, '..'), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

const ROWS = ['tsc', ['static', 'check-pure', 'node', 'scripts/check-pure.mts'].join('\t')]
/** Ambient `GIT_*` (e.g. a hook's `GIT_DIR`) never reaches the in-process CLI. */
const GIT_ENV = Object.fromEntries(
  Object.keys(process.env)
    .filter(k => k.startsWith('GIT_'))
    .map(k => [k, undefined]),
)

async function memo(memoDir: string, mode: 'hits' | 'pass') {
  const r = await runCliInProcess(main, [mode, '--base', 'main'], {
    cwd: repo,
    env: { ...GIT_ENV, KOVO_GATE_MEMO_DIR: join(root, memoDir), KOVO_GATE_NO_MEMO: '' },
    stdin: `${ROWS.join('\n')}\n`,
  })
  assert.equal(r.status, 0, r.stderr)
  return { hits: r.stdout.split('\n').filter(Boolean), stderr: r.stderr }
}

test('an untracked, non-ignored file: pass records nothing and hits reuses nothing', async () => {
  // Clean tree: a PASS recorded here hits.
  await memo('memo-a', 'pass')
  assert.deepEqual((await memo('memo-a', 'hits')).hits, ROWS)

  write('scripts/lib/new-helper.mts', 'export const b = 1\n') // never `git add`ed
  const rec = await memo('memo-b', 'pass')
  assert.match(rec.stderr, /^GATE_MEMO_SKIPPED reason=untracked n=1$/m)
  assert.match(rec.stderr, /GATE_CHECK_MEMO_PASS_NOT_RECORDED rows=2 reason=memo_unavailable/)
  const reuse = await memo('memo-a', 'hits')
  assert.deepEqual(
    reuse.hits,
    [],
    'a PASS of the committed tree is not reused while B is untracked',
  )
  assert.match(reuse.stderr, /^GATE_MEMO_SKIPPED reason=untracked n=1$/m)

  rmSync(join(repo, 'scripts/lib/new-helper.mts'))
  assert.deepEqual(
    (await memo('memo-b', 'hits')).hits,
    [],
    'nothing was recorded while B was untracked',
  )
  assert.deepEqual(
    (await memo('memo-a', 'hits')).hits,
    ROWS,
    'the clean tree hits its own PASS again',
  )
})

test('an ignored untracked file still allows the memo', async () => {
  write('scratch.log', 'noise\n')
  write('node_modules/.package-lock.json', '{"lockfileVersion":3}\n')
  const rec = await memo('memo-c', 'pass')
  assert.doesNotMatch(rec.stderr, /GATE_MEMO_SKIPPED/)
  assert.match(rec.stderr, /GATE_CHECK_MEMO_PASS recorded=2 rows=2/)
  assert.deepEqual((await memo('memo-c', 'hits')).hits, ROWS)
})

/**
 * Gate memo eviction window (scripts/lib/gate-memo.mts `pruneGateMemo`): one gated tree writes ~50 memo entries, so
 * the directory ceiling must hold a whole GATE_MEMO_WINDOW_MS of merge-train traffic. Fresh entries of 25 trees all
 * survive (the old 512-entry ceiling evicted them after ~10 trees); an entry older than the 60-minute window is still
 * pruned, and past the 8192-entry ceiling the oldest entry still goes first.
 */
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
  // Every install prunes over the whole directory (quadratic here), so each tree is installed into its own directory,
  // moved into the shared one, and the last install there prunes over all 650 entries at once.
  mkdirSync(env.KOVO_GATE_MEMO_DIR)
  const [last, ...rest] = trees
  for (const tree of rest) {
    const own = { KOVO_GATE_MEMO_DIR: join(root, `fresh-${tree}`) }
    for (let c = 0; c < CHECKS_PER_TREE; c++)
      assert.equal(installMemoEntry(entryLine(tree, c, now), own, now), null)
    for (const f of memoFiles(own.KOVO_GATE_MEMO_DIR))
      renameSync(join(own.KOVO_GATE_MEMO_DIR, f), join(env.KOVO_GATE_MEMO_DIR, f))
  }
  for (let c = 0; c < CHECKS_PER_TREE; c++)
    assert.equal(installMemoEntry(entryLine(last!, c, now), env, now), null)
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
