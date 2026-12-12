/**
 * FLAKY-TESTS rules b/c + release block:
 *   - auto-quarantine entries validated by the real scripts/run-fast-tests.sh (--check-only): live entry passes with
 *     maxQuarantinedCases 0, an expired one fails the gate, a kernel suite is never auto-quarantinable;
 *   - dispatch dedupe: the first flaky row per test dispatches one fix worker, repeats are `owned`, a repeat after
 *     the fix lands writes ONE structural ticket line (never a second worker);
 *   - scripts/check-release-quarantine.mts (real process) blocks while QUARANTINE.json has any entry;
 *   - merge-queue-daemon --status lines come from the flaky ledger.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { planAutoQuarantine } from '../scripts/lib/flaky-auto-quarantine.mts'
import { AUTO_QUARANTINE_TTL_MS } from '../scripts/test-tiers.ts'
import {
  type FlakyTestRow,
  appendFlakyRows,
  collectFlakyStatus,
  flakyStatusLines,
  flakyStructuralLogPath,
  readFlakyRows,
  recordFlakyFixLandings,
} from '../scripts/lib/flaky-test-ledger.mts'
import { handleFlakyRows } from '../scripts/lib/flaky-test-dispatch.mts'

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

function fakeSpawn() {
  const calls: string[][] = []
  const spawn = (_c: string, argv: string[]) => {
    calls.push(argv)
    const child = Object.assign(new EventEmitter(), { pid: 777, unref() {} })
    setImmediate(() => child.emit('exit', 0, null))
    return child
  }
  return { calls, spawn }
}

test('dispatch dedupe: one fix worker per test; repeat after the fix lands -> one structural ticket line', async t => {
  const stateDir = scratch(t, 'kovo-flaky-d-')
  const s = fakeSpawn()
  const deps = {
    env: {},
    spawn: s.spawn as never,
    startTimeoutMs: 2000,
    pollMs: 10,
    say: () => {},
    now: () => new Date(),
  }
  let n = 0
  const flaky = (): FlakyTestRow => {
    n += 1
    const row: FlakyTestRow = {
      kind: 'flaky_test',
      id: `r${n}`,
      test: F,
      cases: ['c1'],
      baseSha: 'b'.repeat(40),
      fails: 1,
      runs: 3,
      log: '/x.log',
      quarantine: 'quarantined@abc',
      ts: new Date(Date.now() + n).toISOString(),
    }
    appendFlakyRows(stateDir, [row])
    return row
  }
  const ctx = { repo: ROOT, stateDir }
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['dispatch'],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['owned'],
  )
  assert.equal(s.calls.length, 1)
  assert.ok(
    readFileSync(
      join(stateDir, 'flaky-dispatch', 'fix-flaky-sometimes-red.prompt.md'),
      'utf8',
    ).includes('1/3'),
  )
  assert.deepEqual(
    recordFlakyFixLandings(stateDir, ['agents/fix-flaky-sometimes-red'], 'f'.repeat(40)),
    [F],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['structural'],
  )
  assert.deepEqual(
    (await handleFlakyRows(ctx, [flaky()], deps)).map(o => o.action),
    ['structural_open'],
  )
  assert.equal(s.calls.length, 1, 'never a second worker')
  const tickets = readFileSync(flakyStructuralLogPath(stateDir), 'utf8').trim().split('\n')
  assert.equal(tickets.length, 1)
  assert.match(
    tickets[0],
    /FLAKY_STRUCTURAL test=tests\/sometimes-red\.test\.ts fixed_by=ffffffffffff repeat=r3 /,
  )
  const lines = flakyStatusLines(collectFlakyStatus(stateDir)).join('\n')
  assert.match(lines, /flaky_tests: +1/)
  assert.match(
    lines,
    /tests\/sometimes-red\.test\.ts x4 .*fails=1\/3 .*owner=fix-flaky-sometimes-red fix_landed=ffffffff STRUCTURAL/,
  )
  assert.equal(readFlakyRows(stateDir).filter(r => r.kind === 'flaky_dispatched').length, 1)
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
