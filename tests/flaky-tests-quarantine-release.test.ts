/**
 * FLAKY-TESTS rules b/c + release block:
 *   - auto-quarantine entries validated by the real scripts/run-fast-tests.sh (--check-only): live entry passes with
 *     maxQuarantinedCases 0, an expired one fails the gate, a kernel suite is never auto-quarantinable;
 *   - scripts/check-release-quarantine.mts (real process) blocks while QUARANTINE.json has any entry.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  AUTO_QUARANTINE_TTL_MS,
  planAutoQuarantine,
} from '../scripts/lib/flaky-auto-quarantine.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(ROOT, 'scripts', 'run-fast-tests.sh')
const RELEASE = join(ROOT, 'scripts', 'check-release-quarantine.mts')
const F = 'tests/sometimes-red.test.ts'

function scratch(t: TestContext, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function autoEntry(file: string, quarantinedAtMs: number) {
  const doc = planAutoQuarantine(
    { version: 2, maxQuarantinedCases: 0, entries: [] },
    [
      {
        test: file,
        cases: ['c1'],
        baseSha: 'b'.repeat(40),
        fails: 1,
        runs: 3,
        ownerStream: 'fix-flaky-x',
        ledgerRef: 'flaky-tests.jsonl#r1',
      },
    ],
    { nowMs: quarantinedAtMs, isKernelTest: () => false },
  )
  return doc.doc
}

function checkOnly(dir: string, doc: unknown) {
  const q = join(dir, `Q-${Math.random().toString(36).slice(2)}.json`)
  writeFileSync(q, JSON.stringify(doc))
  const r = spawnSync(
    'bash',
    [
      RUNNER,
      '--check-only',
      '--json',
      '--tests-dir',
      join(dir, 'tests'),
      '--quarantine',
      q,
      '--prev-quarantine',
      q,
    ],
    { cwd: ROOT, encoding: 'utf8', timeout: 30_000, env: { ...process.env, FAST_TEST_NOW: '' } },
  )
  return {
    status: r.status,
    errors: ((JSON.parse(r.stdout || '{}').errors ?? []) as string[]).join('\n'),
    raw: r.stdout + r.stderr,
  }
}

test('run-fast-tests: live auto entry passes under cap 0; expired fails the gate; kernel suite rejected', t => {
  const dir = scratch(t, 'kovo-flaky-q-')
  mkdirSync(join(dir, 'tests'))
  for (const f of [F, 'tests/sample-oracle.test.ts']) writeFileSync(join(dir, f), 'export {}\n')
  const live = checkOnly(dir, autoEntry(F, Date.now() - 60_000))
  assert.equal(live.status, 0, live.raw)
  const expired = checkOnly(dir, autoEntry(F, Date.now() - AUTO_QUARANTINE_TTL_MS - 60_000))
  assert.notEqual(expired.status, 0)
  assert.match(expired.errors, /expired auto-quarantine/)
  const kernel = checkOnly(dir, autoEntry('tests/sample-oracle.test.ts', Date.now() - 60_000))
  assert.notEqual(kernel.status, 0)
  assert.match(kernel.errors, /kernel\/critical suites are never auto-quarantined/)
  const manual = autoEntry(F, Date.now()) as unknown as { entries: Record<string, unknown>[] }
  delete manual.entries[0].autoQuarantine
  const m = checkOnly(dir, manual)
  assert.match(
    m.errors,
    /quarantine cap exceeded \(1 entries > maxQuarantinedCases=0\)/,
    'manual cap stays 0',
  )
})

test('release block: check-release-quarantine exits 1 while QUARANTINE.json has any entry, 0 when empty', t => {
  const repo = scratch(t, 'kovo-flaky-rel-')
  const git = (...a: string[]) =>
    spawnSync('git', a, {
      cwd: repo,
      encoding: 'utf8',
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 't',
        GIT_AUTHOR_EMAIL: 't@t',
        GIT_COMMITTER_NAME: 't',
        GIT_COMMITTER_EMAIL: 't@t',
      },
    })
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'tests'))
  const commit = (doc: unknown) => {
    writeFileSync(join(repo, 'tests', 'QUARANTINE.json'), JSON.stringify(doc))
    git('add', '-A')
    git('commit', '-q', '-m', 'q')
    return git('rev-parse', 'HEAD').stdout.trim()
  }
  const clean = commit({ version: 2, maxQuarantinedCases: 0, entries: [] })
  const dirty = commit(autoEntry(F, Date.now()))
  const run = (...a: string[]) =>
    spawnSync(process.execPath, [RELEASE, ...a], { cwd: repo, encoding: 'utf8', timeout: 10_000 })
  assert.equal(run('--ref', clean).status, 0)
  const blocked = run('--ref', dirty)
  assert.equal(blocked.status, 1)
  assert.match(
    blocked.stderr,
    /BLOCKED — 1 quarantined case\(s\)[\s\S]*sometimes-red\.test\.ts :: c1 .*auto=flaky/,
  )
  assert.equal(run('--file', join(repo, 'tests', 'QUARANTINE.json')).status, 1)
  assert.equal(run('--ref', 'nope').status, 2, 'unreadable fails closed')
  const wf = readFileSync(join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8')
  assert.match(wf, /run: node scripts\/check-release-quarantine\.mts --ref "\$RELEASE_SHA"/)
})
