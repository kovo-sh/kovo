// `scripts/check-no-oss-vuln-leaks.mts` real process against a throwaway git repo (<2s): commit messages of
// `merge-base(--base, HEAD)..HEAD` are read (HEAD alone when the range is empty), and an untracked
// (unignored) `plans/` file fails exactly like a tracked one.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const SCRIPT = fileURLToPath(new URL('../scripts/check-no-oss-vuln-leaks.mts', import.meta.url))
/** A synthetic disclosure-style case id, assembled at runtime so this file itself never carries one. */
const CASE_ID = ['app', 'vuln', '007'].join('-')
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }

function repo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'oss-leaks-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, env: ENV, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Leak Test')
  git('config', 'user.email', 'leak@example.invalid')
  writeFileSync(join(dir, 'README.md'), '# app-a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const run = (...extra: string[]) =>
    spawnSync(process.execPath, [SCRIPT, '--base', 'main', ...extra], {
      cwd: dir,
      env: ENV,
      encoding: 'utf8',
    })
  return { dir, git, run }
}

test('clean branch passes; HEAD alone is scanned when the range is empty', t => {
  const { run } = repo(t)
  const r = run()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /OK \(1 files/)
})

test('every commit message in the branch range is scanned, not only HEAD', t => {
  const { dir, git, run } = repo(t)
  git('checkout', '-q', '-b', 'feat')
  writeFileSync(join(dir, 'a.ts'), 'export const a = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', `fix: ${CASE_ID} reproduction`)
  writeFileSync(join(dir, 'b.ts'), 'export const b = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'chore: clean follow-up')
  const r = run()
  assert.equal(r.status, 1, r.stdout)
  const sha = git('rev-parse', 'HEAD~1').slice(0, 12)
  assert.match(
    r.stderr,
    new RegExp(`FAIL commit ${sha} message line 1: disclosure-id ${CASE_ID.slice(2)}`),
  )
  assert.doesNotMatch(r.stderr, new RegExp(`commit ${git('rev-parse', 'HEAD').slice(0, 12)}`))
})

test('what one commit of the branch adds and a later one deletes is still a hit in that commit', t => {
  const { dir, git, run } = repo(t)
  git('checkout', '-q', '-b', 'feat')
  mkdirSync(join(dir, 'plans'))
  writeFileSync(join(dir, 'plans', 'x.md'), 'ledger\n')
  writeFileSync(join(dir, 'a.ts'), `export const a = 1\n// ${CASE_ID}\n`)
  git('add', '-A')
  git('commit', '-q', '-m', 'add')
  git('rm', '-q', '-r', 'plans', 'a.ts')
  git('commit', '-q', '-m', 'remove')
  const r = run()
  assert.equal(r.status, 1, r.stdout)
  const at = `FAIL commit ${git('rev-parse', 'HEAD~1').slice(0, 12)} added`
  assert.ok(r.stderr.includes(`${at} a.ts:2: disclosure-id ${CASE_ID.slice(2)}`), r.stderr)
  assert.ok(r.stderr.includes(`${at} plans/x.md:0: plans`), r.stderr)
})

test('an untracked plans/ file fails closed; an ignored one does not', t => {
  const { dir, run } = repo(t)
  mkdirSync(join(dir, 'plans'))
  writeFileSync(join(dir, 'plans', 'ledger.md'), '# ledger\n')
  const r = run()
  assert.equal(r.status, 1, r.stdout)
  assert.match(r.stderr, /FAIL plans plans\/ledger\.md/)
  writeFileSync(join(dir, '.git', 'info', 'exclude'), '/plans/\n')
  assert.equal(run().status, 0)
})

test('--private-targets checks a multi-part name in both its dash-joined and compact spellings', t => {
  const { dir, git, run } = repo(t)
  const targets = join(dir, '.git', 'private-targets.txt')
  writeFileSync(targets, '# synthetic\nZork Quux\n')
  assert.equal(run('--private-targets', targets).status, 0)
  for (const spelling of ['zork-quux', 'zorkquux', 'ZorkQuux', 'Zork Quux']) {
    writeFileSync(join(dir, 'notes.md'), `see ${spelling} here\n`)
    git('add', 'notes.md')
    const r = run('--private-targets', targets)
    assert.equal(r.status, 1, `${spelling}: ${r.stdout}`)
    assert.match(r.stderr, /notes\.md:1 target-token zork/)
  }
})

test('bytes that are no text are no words, in the tree and in a commit', t => {
  const { dir, git, run } = repo(t)
  const targets = join(dir, '.git', 'private-targets.txt')
  writeFileSync(targets, 'q7z\n')
  git('checkout', '-q', '-b', 'feat')
  const png = [0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, 0, 0, 0, 13]
  const bytes = Buffer.from([...png, 0xf1, 0x02, 0x51, 0x37, 0x7a, 0x9c, 0x00, 0xe4])
  writeFileSync(join(dir, 'shot.png'), bytes)
  git('add', '-A')
  git('commit', '-q', '-m', 'add an image')
  const clean = run('--private-targets', targets)
  assert.equal(clean.status, 0, clean.stderr)
  writeFileSync(join(dir, 'shot.txt'), 'see q7z\n')
  git('add', '-A')
  assert.equal(run('--private-targets', targets).status, 1)
})
