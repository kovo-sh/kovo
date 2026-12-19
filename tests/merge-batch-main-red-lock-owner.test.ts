/**
 * writeMainRedLock (scripts/lib/merge-batch-main-red.mts) never overwrites a red lock another writer owns: a CI-heal
 * (`source=ci_auto_heal`) or manual `--set-red-lock` lock stamped mid-gate stays byte-identical (else it would become
 * a revertible merge_batch_main_red lock that red-revert then clears) and is reported as `MAIN_RED_LOCK_KEPT`; an
 * absent lock is created with `source=merge_batch_main_red`; merge-batch's own lock is refreshed. Each case runs the
 * real module in a child `node` process (stderr is the report channel). No git, no network.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-batch-main-red.mts')).href

function stateDir(t: TestContext) {
  const d = mkdtempSync(join(tmpdir(), 'kovo-red-lock-owner-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return { dir: d, lockFile: join(d, 'main-red.lock') }
}

/** Run the real writeMainRedLock in a child process; returns its stderr. */
function write(lockFile: string, baseSha: string, tests: string[]) {
  const src =
    `import { writeMainRedLock } from ${JSON.stringify(LIB)}\n` +
    `writeMainRedLock(${JSON.stringify(lockFile)}, { base: 'main', baseSha: ${JSON.stringify(baseSha)}, ` +
    `tests: ${JSON.stringify(tests)}, at: '2026-12-13T00:00:00.000Z' })\n`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stderr
}

const SHA1 = '1'.repeat(40)
const SHA2 = '2'.repeat(40)

test('existing ci_auto_heal lock -> bytes and inode unchanged, reported as kept', t => {
  const { dir, lockFile } = stateDir(t)
  const ci = `locked_at=x\nsha=${SHA1}\nreason=CI ci run #42 concluded failure\nsource=ci_auto_heal\nfailed_tests=tests/x.test.ts\n`
  writeFileSync(lockFile, ci)
  const ino = statSync(lockFile).ino
  const err = write(lockFile, SHA2, ['tests/y.test.ts'])
  assert.equal(readFileSync(lockFile, 'utf8'), ci)
  assert.equal(statSync(lockFile).ino, ino)
  assert.match(
    err,
    /^MAIN_RED_LOCK_KEPT file=\S+main-red\.lock source=ci_auto_heal reason=lock_owned_by_other_writer$/m,
  )
  assert.deepEqual(readdirSync(dir), ['main-red.lock'], 'no tmp file left behind')
})

test('existing manual --set-red-lock lock (no source) -> unchanged, reported as manual', t => {
  const { lockFile } = stateDir(t)
  const manual = `locked_at=x\nsha=${SHA1}\nreason=operator hold\n`
  writeFileSync(lockFile, manual)
  const err = write(lockFile, SHA2, ['tests/y.test.ts'])
  assert.equal(readFileSync(lockFile, 'utf8'), manual)
  assert.match(err, /MAIN_RED_LOCK_KEPT .* source=manual /)
})

test('absent lock -> created with source=merge_batch_main_red and the failing tests', t => {
  const { dir, lockFile } = stateDir(t)
  const err = write(lockFile, SHA1, ['tests/a.test.ts', 'tests/b.test.ts'])
  const text = readFileSync(lockFile, 'utf8')
  assert.match(text, /^source=merge_batch_main_red$/m)
  assert.match(text, new RegExp(`^sha=${SHA1}$`, 'm'))
  assert.match(text, /tests\/a\.test\.ts/)
  assert.doesNotMatch(err, /MAIN_RED_LOCK_KEPT/)
  assert.deepEqual(readdirSync(dir), ['main-red.lock'], 'no tmp file left behind')
})

test("merge-batch's own lock -> refreshed to the new base sha", t => {
  const { lockFile } = stateDir(t)
  write(lockFile, SHA1, ['tests/a.test.ts'])
  const err = write(lockFile, SHA2, ['tests/c.test.ts'])
  const text = readFileSync(lockFile, 'utf8')
  assert.match(text, new RegExp(`^sha=${SHA2}$`, 'm'))
  assert.match(text, /^source=merge_batch_main_red$/m)
  assert.match(text, /tests\/c\.test\.ts/)
  assert.doesNotMatch(err, /MAIN_RED_LOCK_KEPT/)
})
