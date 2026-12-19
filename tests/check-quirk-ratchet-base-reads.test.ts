// `scripts/check-quirk-ratchet.ts` real process over a throwaway git copy of the repo's open-fn inventory (<2s):
// an untouched inventory needs zero base blob reads, a record deleted since `--base` is read back from the base blob
// (one `git cat-file --batch`) and reported as removed, and an untracked record whose identity the base lacks still
// fails the shrink-only ratchet (exit 1) — the fast path never skips the identity check.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseOpenFnTarget } from './helpers/quirk-kit/ratchet-and-shrink.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(ROOT, 'scripts', 'check-quirk-ratchet.ts')
const OPEN_FN = 'tests/fixtures/quirk-matrix/open-fn'
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }

type Report = {
  ok: boolean
  inventories: {
    root: string
    count: number
    baseCount: number
    added: string[]
    removed: string[]
  }[]
  violations: { kind: string; keys: string[] }[]
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'quirk-ratchet-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: dir, env: ENV, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Quirk Test')
  git('config', 'user.email', 'quirk@example.invalid')
  cpSync(join(ROOT, OPEN_FN), join(dir, OPEN_FN), { recursive: true })
  const records = git('ls-files', '--others', '-z', '--', OPEN_FN)
    .split('\0')
    .filter(Boolean)
    .sort()
  assert.ok(records.length >= 2, 'the repo ships open-fn records to copy')
  const identity = (path: string) => {
    const t = parseOpenFnTarget(basename(path, '.json'), readFileSync(join(dir, path), 'utf8'))
    return `${t.shard}/${t.defect}/${t.wire}`
  }
  const run = (base: string) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--base', base, '--json'], {
      cwd: dir,
      env: ENV,
      encoding: 'utf8',
    })
    const report = JSON.parse(r.stdout) as Report
    return {
      status: r.status,
      report,
      openFn: report.inventories.find(i => i.root === `${OPEN_FN}/`)!,
    }
  }
  return { dir, git, records, identity, run }
}

test('an untouched inventory passes with base identities equal to the working ones', t => {
  const { git, records, run } = fixture(t)
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const { status, report, openFn } = run('HEAD')
  assert.equal(status, 0, JSON.stringify(report))
  assert.equal(openFn.count, records.length)
  assert.equal(openFn.baseCount, records.length)
  assert.deepEqual([openFn.added, openFn.removed], [[], []])
})

test('a record deleted since base is read back from the base blob and reported removed', t => {
  const { git, records, identity, run } = fixture(t)
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const gone = records[0]!
  const id = identity(gone)
  git('rm', '-q', gone)
  const { status, openFn } = run('HEAD')
  assert.equal(status, 0)
  assert.deepEqual(openFn.removed, [id])
  assert.equal(openFn.baseCount, records.length)
  assert.equal(openFn.count, records.length - 1)
})

test('an untracked record whose identity the base lacks fails the shrink-only ratchet', t => {
  const { git, records, identity, run } = fixture(t)
  const fresh = records[0]!
  const id = identity(fresh)
  git('add', '-A', '--', ...records.slice(1))
  git('commit', '-q', '-m', 'base without one record')
  const { status, report, openFn } = run('HEAD')
  assert.equal(status, 1, JSON.stringify(report))
  assert.equal(report.ok, false)
  assert.deepEqual(openFn.added, [id])
  assert.deepEqual(
    report.violations.filter(v => v.kind === 'tdd_target_grew').flatMap(v => v.keys),
    [id],
  )
})
