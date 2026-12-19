/**
 * main-red.lock stable id (scripts/lib/main-red-lock-ownership.mts): a `lockId=` line is minted once when a lock is
 * created and kept by every same-writer rewrite (bisect re-stamp, new failing-tests list), so compare-and-clear on
 * the id survives a re-stamp, while a foreign lock (another writer, a legacy id-less lock, a different id) is never
 * cleared. Real child processes: the primitive's CLI (merge-stream.sh's only write / delete path) and
 * `merge-stream.sh --set-red-lock`; no git gate, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  clearCiRedLock,
  clearRedLockById,
  readRedLock,
  stampRedLock,
} from '../scripts/lib/main-red-lock-ownership.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts/lib/main-red-lock-ownership.mts')
const MERGE_STREAM = join(ROOT, 'scripts/merge-stream.sh')
const ID_RE = /^lockId=(rl-[0-9a-f]{24})$/m

const ciLock = (at: string, tests: string, run = 9) =>
  `locked_at=${at}\nbase=main\nsha=abcdef1\nreason=CI verify.yml run #${run} concluded failure on main\n` +
  `source=ci_check\nfailed_tests=${tests}\n`

function dir(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-red-lock-id-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return { root, lockFile: join(root, 'state', 'main-red.lock') }
}

/** The primitive's CLI as merge-stream.sh runs it. */
function cli(args: string[], input = '') {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    input,
    encoding: 'utf8',
    timeout: 10_000,
  })
  return { code: r.status, out: r.stdout.trim(), err: r.stderr }
}

test('a same-writer rewrite keeps the lockId; another writer replaces it with a fresh id', t => {
  const { lockFile } = dir(t)
  const made = cli(
    ['stamp', '--file', lockFile, '--mode', 'replace'],
    ciLock('t0', 'tests/a.test.ts'),
  )
  assert.equal(made.code, 0, made.err)
  const [outcome, id] = made.out.split(' ')
  assert.equal(outcome, 'created')
  assert.equal(ID_RE.exec(readFileSync(lockFile, 'utf8'))?.[1], id)
  assert.equal(cli(['identity', '--file', lockFile]).out.split(' ')[0], id)

  // Bisect re-stamp of the same red (fresh locked_at, new tests list): same id, new content.
  const again = cli(
    ['stamp', '--file', lockFile, '--mode', 'replace'],
    ciLock('t1', 'tests/a.test.ts,tests/b.test.ts'),
  )
  assert.equal(again.out, `rewritten ${id}`)
  const text = readFileSync(lockFile, 'utf8')
  assert.ok(text.startsWith(ciLock('t1', 'tests/a.test.ts,tests/b.test.ts')), text)
  assert.equal(text.match(/^lockId=/gm)?.length, 1)

  // A forged lockId= in the body is dropped: the writer cannot pick the id.
  const forged = `${ciLock('t2', 'tests/a.test.ts')}lockId=rl-000000000000000000000000\n`
  assert.equal(
    cli(['stamp', '--file', lockFile, '--mode', 'replace'], forged).out,
    `rewritten ${id}`,
  )

  // An operator --set-red-lock style lock (no source=) replaces the CI lock: fresh id.
  const manual = cli(
    ['stamp', '--file', lockFile, '--mode', 'replace'],
    'locked_at=t3\nreason=hold\n',
  )
  const [replaced, manualId] = manual.out.split(' ')
  assert.equal(replaced, 'replaced')
  assert.notEqual(manualId, id)
})

test('compare-and-clear on the id: a foreign id never clears, the stamped id clears across a rewrite', t => {
  const { lockFile } = dir(t)
  const a = stampRedLock(lockFile, ciLock('t0', 'tests/a.test.ts'), 'replace')
  assert.equal(a.outcome, 'created')
  const id = readRedLock(lockFile)?.token ?? ''
  stampRedLock(lockFile, ciLock('t1', 'tests/a.test.ts'), 'replace')
  const before = readFileSync(lockFile, 'utf8')
  const ino = statSync(lockFile).ino

  const foreign = cli(['clear', '--file', lockFile, '--id', 'rl-ffffffffffffffffffffffff'])
  assert.equal(foreign.code, 1)
  assert.equal(foreign.out, 'kept')
  assert.equal(readFileSync(lockFile, 'utf8'), before, 'foreign id: bytes unchanged')
  assert.equal(statSync(lockFile).ino, ino, 'foreign id: the same file (put back by link)')
  assert.equal(clearRedLockById(lockFile, createHash('sha256').update(before).digest('hex')), false)
  assert.equal(
    cli(['clear', '--file', lockFile, '--id', 'nothex']).code,
    2,
    'invalid token rejected',
  )

  const ok = cli(['clear', '--file', lockFile, '--id', id])
  assert.equal(ok.code, 0, ok.err)
  assert.ok(!existsSync(lockFile), 'the re-stamped lock with the same id is cleared')
  assert.equal(
    cli(['clear', '--file', lockFile, '--id', id]).code,
    1,
    'absent lock: nothing cleared',
  )
})

test('legacy id-less lock: identity is the sha256 of its exact text; a new id-less text is a new lock', t => {
  const { lockFile } = dir(t)
  mkdirSync(dirname(lockFile), { recursive: true })
  const text = ciLock('t0', 'tests/a.test.ts')
  writeFileSync(lockFile, text)
  const digest = createHash('sha256').update(text).digest('hex')
  const lock = readRedLock(lockFile)
  assert.deepEqual(lock?.identity, { kind: 'legacy', digest })
  writeFileSync(lockFile, ciLock('t1', 'tests/a.test.ts'))
  assert.equal(
    cli(['clear', '--file', lockFile, '--id', digest]).code,
    1,
    'rewritten legacy lock kept',
  )
  const exact = `${statSync(lockFile).ino}:${createHash('sha256').update(readFileSync(lockFile)).digest('hex')}`
  assert.equal(cli(['clear', '--file', lockFile, '--exact', `${exact}0`]).code, 1)
  assert.equal(cli(['clear', '--file', lockFile, '--exact', exact]).code, 0)
  assert.ok(!existsSync(lockFile))
  // A same-source stamp over a legacy lock cannot inherit an id: it mints one.
  writeFileSync(lockFile, text)
  const r = stampRedLock(lockFile, ciLock('t2', 'tests/a.test.ts'), 'replace')
  assert.equal(r.outcome, 'rewritten')
  assert.match(readFileSync(lockFile, 'utf8'), ID_RE)
})

test("create / refresh-own never touch another writer's lock; ci-auto-heal clears only a still-claimed id", t => {
  const { lockFile } = dir(t)
  stampRedLock(lockFile, ciLock('t0', 'tests/a.test.ts'), 'create')
  const ci = readFileSync(lockFile, 'utf8')
  const own =
    'locked_at=t1\nsha=abcdef1\nreason=merge-batch MAIN_RED\nsource=merge_batch_main_red\n'
  for (const mode of ['create', 'refresh-own'] as const) {
    const r = stampRedLock(lockFile, own, mode)
    assert.equal(r.outcome, 'kept', mode)
    assert.equal(readFileSync(lockFile, 'utf8'), ci, `${mode}: foreign bytes unchanged`)
  }
  // ci-auto-heal: snapshot claims run #9; a same-id re-stamp for run #10 is not that run's lock any more.
  const snap = readRedLock(lockFile)
  stampRedLock(lockFile, ciLock('t2', 'tests/a.test.ts', 10), 'replace')
  assert.equal(readRedLock(lockFile)?.token, snap?.token)
  assert.equal(
    clearCiRedLock(lockFile, snap, l => l.runId === '9', false),
    false,
  )
  assert.ok(existsSync(lockFile))
  assert.equal(
    clearCiRedLock(lockFile, readRedLock(lockFile), l => l.runId === '10', false),
    true,
  )
  assert.ok(!existsSync(lockFile))
})

test('merge-stream.sh --set-red-lock stamps through the primitive: a repeat keeps the lockId', t => {
  const { root, lockFile } = dir(t)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    KOVO_GATE_STATE_DIR: dirname(lockFile),
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'x'],
  ])
    assert.equal(spawnSync('git', ['-C', repo, ...args], { env }).status, 0)
  const setLock = (reason: string) => {
    const r = spawnSync('bash', [MERGE_STREAM, '--set-red-lock', reason], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    return readFileSync(lockFile, 'utf8')
  }
  const first = setLock('hold one')
  const second = setLock('hold two')
  assert.match(second, /^reason=hold two$/m)
  assert.equal(ID_RE.exec(second)?.[1], ID_RE.exec(first)?.[1])
  assert.ok(ID_RE.test(first), first)
})
