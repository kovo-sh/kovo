/**
 * The post-review closure check reads the WHOLE `check-kernel-review.ts --list-pending --json` scan
 * (lib/kernel-review-closure-scan.mts), never `runProcess`'s in-memory 64 KiB OUTPUT_TAIL_BYTES tail. The real
 * `scripts/kernel-review-loop.mjs` process, end to end: a scan larger than the tail with the CLOSED marker near the
 * start is approved; a scan as large that genuinely lacks the marker still fails closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const RID = 'k1-closure-full-scan-r1'
const BYPASS = `${RID}-fp`
/** Fixture size only: `runProcess` keeps the last 64 KiB in memory; the fake scan is several times larger. */
const TAIL_BYTES = 64 * 1024

/** A `--list-pending --json` stand-in: `closed[0]` is `first`, then padding entries that outgrow the tail. */
const bigScanScript = (first: string): string => `
const pad = 'x'.repeat(200)
const closed = [{ reviewId: '${first}' }]
for (let i = 0; i < ${(4 * TAIL_BYTES) / 200}; i++) closed.push({ reviewId: 'padding-' + i, note: pad })
console.log(JSON.stringify({ closed, open: [], window: 'all' }, null, 2))
`

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** The reviewer stand-in: pins the FP case at the worktree HEAD with both trailers, then writes APPROVED. */
const DISPATCH = `
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
const wt = process.argv[process.argv.indexOf('--worktree') + 1]
for (const dir of ['corpus', 'pin-signatures']) mkdirSync(wt + '/tests/parity/' + dir, { recursive: true })
writeFileSync(wt + '/tests/parity/corpus/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', side: 'fp', expected: { confirmed: false } }))
writeFileSync(wt + '/tests/parity/pin-signatures/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', signature: 'sig' }))
execFileSync('git', ['-C', wt, 'add', 'tests/parity'])
const msg = 'test(parity): pin ${BYPASS}\\n\\nReviewed-by: claude-opus-5-6 ${BYPASS}\\nCloses-post-review: ${RID}\\n'
execFileSync('git', ['-C', wt, 'commit', '-q', '-m', msg])
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
`

function runLoop(t: TestContext, firstClosed: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-closure-scan-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, text: string) => {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  put('scripts/worker-gate.sh', 'echo "preflight green"; exit 0\n')
  put(
    'scripts/check-kernel-review.ts',
    `if (process.argv.includes('--list-pending')) {${bigScanScript(firstClosed)}}\n`,
  )
  put('tests/kernel-property-fn-fp-fuzzer.test.ts', '')
  put('src/kernel.txt', 'v0\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  put('src/kernel.txt', 'v1\n')
  git(repo, 'commit', '-q', '-am', `kernel change\n\nPost-review: pending ${RID}`)
  const landed = git(repo, 'rev-parse', 'HEAD')
  const wt = join(dir, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', `agents/r305-close-${RID}`, wt, landed)
  writeFileSync(join(dir, 'dispatch.mjs'), DISPATCH)
  const logDir = join(dir, 'logs')
  const argv = ['--worktree', wt, '--base', base, '--bypass-id', BYPASS, '--review-id', RID]
  argv.push('--max-rounds', '1', '--max-fuzz-fixes', '0', '--fuzz-attested', landed)
  argv.push('--log-dir', logDir)
  const r = spawnSync(process.execPath, [LOOP, ...argv], {
    cwd: wt,
    encoding: 'utf8',
    env: {
      ...GIT_ENV,
      HOME: dir,
      KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
      KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'dispatch.mjs'),
      KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
      KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
    },
  })
  // The regression precondition: the teed scan is far larger than the in-memory tail.
  const scanLog = readFileSync(join(logDir, 'list-pending-r1.log'), 'utf8')
  assert.ok(scanLog.length > 2 * TAIL_BYTES, `scan is ${scanLog.length} bytes`)
  return { r, all: `${r.stdout}\n${r.stderr}` }
}

test('a scan larger than the output tail with the CLOSED marker near the start is approved', t => {
  const { r, all } = runLoop(t, RID)
  assert.equal(r.status, 0, all)
  assert.match(r.stdout, /DONE status=approved exit=0/)
  assert.doesNotMatch(all, /without a parseable scan/)
})

test('a scan as large that lacks the CLOSED marker still fails closed', t => {
  const { r, all } = runLoop(t, 'some-other-review')
  assert.equal(r.status, 1, all)
  assert.doesNotMatch(r.stdout, /status=approved/)
  assert.match(
    all,
    new RegExp(`post-review ${RID} is not pending in the scanned history \\(all\\)`),
  )
})
