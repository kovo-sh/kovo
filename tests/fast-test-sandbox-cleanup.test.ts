/**
 * `scripts/run-fast-tests.sh` end to end: a sandbox / suite-state dir whose removal keeps failing with `ENOTEMPTY`
 * (a leaked grandchild still writing) never aborts the run. A runner `--import` fs hook makes every `rmSync` under
 * the run's TMPDIR throw `ENOTEMPTY`; the run still completes, logs one `SANDBOX_CLEANUP_DEFERRED` line per dir
 * (batched `kb-*`, isolated re-run `kf-*`, suite-state `s-*`), leaves the dirs behind, and reports the real per-file
 * verdicts and exit code.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const DENY_RM_HOOK = [
  "import fs from 'node:fs'",
  "import { syncBuiltinESMExports } from 'node:module'",
  'const root = process.env.FTSC_DENY_RM_ROOT',
  'const log = process.env.FTSC_DENY_RM_LOG',
  'const realRmSync = fs.rmSync',
  'fs.rmSync = (path, opts) => {',
  "  if (!root || !String(path).startsWith(root + '/')) return realRmSync(path, opts)",
  "  fs.appendFileSync(log, JSON.stringify({ path: String(path), maxRetries: opts?.maxRetries ?? 0 }) + '\\n')",
  "  const err = new Error(`ENOTEMPTY: directory not empty, rmdir '${path}'`)",
  "  err.code = 'ENOTEMPTY'",
  '  throw err',
  '}',
  'syncBuiltinESMExports()',
].join('\n')

test('run-fast-tests.sh: ENOTEMPTY sandbox cleanup is deferred, never aborts the run or changes verdicts', t => {
  const dir = mkdtempSync(join(tmpdir(), 'ftsc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'shadow-root')
  const testsDir = join(root, 'tests')
  const runTmp = join(dir, 'tmp')
  for (const d of [testsDir, runTmp]) mkdirSync(d, { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
  const fixture = (name: string, ok: boolean) =>
    [
      "import assert from 'node:assert/strict'",
      "import { test } from 'node:test'",
      `test('${name}', () => assert.equal(${ok ? 1 : 2}, 1))`,
    ].join('\n') + '\n'
  const names = ['ok-a', 'bad-b']
  for (const n of names)
    writeFileSync(join(testsDir, `${n}.test.ts`), fixture(n, !n.startsWith('bad')))
  const seed = join(dir, 'seed.json')
  writeFileSync(
    seed,
    JSON.stringify({
      version: 1,
      files: Object.fromEntries(names.map(n => [`tests/${n}.test.ts`, 100])),
    }),
  )
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const hook = join(dir, 'deny-rm-hook.mjs')
  writeFileSync(hook, `${DENY_RM_HOOK}\n`)
  const hookLog = join(dir, 'deny-rm.jsonl')
  const res = spawnSync(
    'bash',
    [
      join(root, 'scripts/run-fast-tests.sh'),
      '--suites-only',
      '--json',
      '--jobs',
      '2',
      '--tests-dir',
      testsDir,
      '--quarantine',
      qPath,
    ],
    {
      cwd: root,
      env: {
        ...process.env,
        NODE_OPTIONS: `--import=${hook}`,
        FTSC_DENY_RM_ROOT: runTmp,
        FTSC_DENY_RM_LOG: hookLog,
        TMPDIR: runTmp,
        KOVO_SUITE_STATE_ROOT: '',
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_AFFECTED_FIRST: '0',
        KOVO_NO_FLAKE_RETRY: '1',
        KOVO_FAST_TEST_BATCH_SEED: seed,
        KOVO_FAST_TEST_BATCH_SIZE: '8',
        KOVO_STATE_DIR: join(dir, 'state'),
        KOVO_CACHE_DIR: join(dir, 'cache'),
        KOVO_TEST_SLOTS: '2',
      },
      encoding: 'utf8',
      timeout: 90_000,
    },
  )
  assert.doesNotMatch(res.stderr, /run-fast-tests: FAIL/, 'cleanup never crashes the runner')
  assert.equal(res.status, 1, `the real bad-b failure sets the exit code\n${res.stderr}`)
  const r = JSON.parse(res.stdout) as { files: Array<{ file: string; mode: string; ok: boolean }> }
  assert.deepEqual(Object.fromEntries(r.files.map(f => [f.file, `${f.mode}:${f.ok}`])), {
    'tests/ok-a.test.ts': 'batch:true',
    'tests/bad-b.test.ts': 'batch-fallback:false',
  })
  const deferred = [...res.stderr.matchAll(/^SANDBOX_CLEANUP_DEFERRED dir=(\S+) code=(\S+)$/gm)]
  const byKind = (prefix: string) => deferred.filter(m => basename(m[1]).startsWith(prefix))
  assert.equal(byKind('kb-').length, 1, 'the batch sandbox is deferred once')
  assert.equal(byKind('kf-').length, 1, 'the isolated re-run sandbox is deferred once')
  assert.equal(byKind('s-').length, 2, 'both suite-state dirs are deferred')
  assert.equal(new Set(deferred.map(m => m[1])).size, deferred.length, 'one line per dir')
  for (const m of deferred) {
    assert.equal(m[2], 'ENOTEMPTY')
    assert.ok(existsSync(m[1]), `${m[1]} is left for the orphan reaper`)
  }
  const attempts = readFileSync(hookLog, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { path: string; maxRetries: number })
  assert.ok(attempts.length >= deferred.length)
  assert.ok(
    attempts.every(a => a.maxRetries > 0),
    'every removal asks rmSync to retry a racing writer',
  )
})
