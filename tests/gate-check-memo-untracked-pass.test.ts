/**
 * QA bug-hunt ad41959a0: the gate check memo is keyed on HEAD^{tree}, so a PASS produced while an untracked,
 * non-ignored file exists (a file the committed tree lacks) must never be recorded or reused. The real
 * `gate-check-memo.mts` CLI (`main`, run in-process) skips the memo on both its `pass` and `hits` paths
 * (`GATE_MEMO_SKIPPED reason=untracked n=<count>`), while an untracked file matched by .gitignore still lets the memo
 * record and hit.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { main } from '../scripts/lib/gate-check-memo.mts'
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
