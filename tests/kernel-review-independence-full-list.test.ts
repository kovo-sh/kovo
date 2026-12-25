/**
 * The post-approval independence-breach check reads the WHOLE `git diff --name-only` file list from the teed log
 * (lib/kernel-review-closure-scan.mts `readTeedLog`), never `runProcess`'s in-memory 64 KiB OUTPUT_TAIL_BYTES tail.
 * The real `scripts/kernel-review-loop.mjs` process, end to end: the reviewer commits one non-parity file that sorts
 * first plus enough equal-length parity files that the tail is cut exactly on a newline and holds only parity paths.
 * Approval must still fail as a breach; the same list without the foreign file stays approved (clean twin).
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
const RID = 'k1-independence-full-list-r1'
const BYPASS = `${RID}-fp`
/** Fixture size only: `runProcess` keeps the last 64 KiB in memory. */
const TAIL_BYTES = 64 * 1024
/** Every padding path line is exactly LINE bytes (newline included), so LINE | TAIL_BYTES cuts the tail on a newline. */
const LINE = 64
const PAD_FILES = TAIL_BYTES / LINE + 200
const FOREIGN = 'src/reviewer-edit.txt'

const padPath = (i: number): string => {
  const head = `tests/parity/zz-pad/pad-${String(i).padStart(5, '0')}-`
  return `${head}${'x'.repeat(LINE - 1 - head.length - '.json'.length)}.json`
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** The reviewer stand-in: pins the FP case plus padding (and optionally a foreign file), then writes APPROVED. */
const dispatchScript = (foreign: boolean): string => `
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
const wt = process.argv[process.argv.indexOf('--worktree') + 1]
for (const dir of ['corpus', 'pin-signatures', 'zz-pad']) mkdirSync(wt + '/tests/parity/' + dir, { recursive: true })
writeFileSync(wt + '/tests/parity/corpus/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', side: 'fp', expected: { confirmed: false } }))
writeFileSync(wt + '/tests/parity/pin-signatures/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', signature: 'sig' }))
for (const p of ${JSON.stringify(Array.from({ length: PAD_FILES }, (_, i) => padPath(i)))}) writeFileSync(wt + '/' + p, '{}')
${foreign ? `writeFileSync(wt + '/${FOREIGN}', 'reviewer edit\\n')` : ''}
execFileSync('git', ['-C', wt, 'add', '-A'])
const msg = 'test(parity): pin ${BYPASS}\\n\\nReviewed-by: claude-opus-5-6 ${BYPASS}\\nCloses-post-review: ${RID}\\n'
execFileSync('git', ['-C', wt, 'commit', '-q', '-m', msg])
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
`

function runLoop(t: TestContext, foreign: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-independence-list-'))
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
    `if (process.argv.includes('--list-pending')) console.log(JSON.stringify({ closed: [{ reviewId: '${RID}' }], open: [], window: 'all' }, null, 2))\n`,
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
  writeFileSync(join(dir, 'dispatch.mjs'), dispatchScript(foreign))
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
  // Regression preconditions: the list outgrows the tail, the tail is cut exactly on a newline, and every path the
  // tail would keep is parity-writable (the foreign path sorts first, outside it).
  const list = readFileSync(join(logDir, 'reviewer-files-r1.log'), 'utf8')
  assert.ok(list.length > TAIL_BYTES, `list is ${list.length} bytes`)
  const tail = list.slice(-TAIL_BYTES)
  assert.equal(list[list.length - TAIL_BYTES - 1], '\n', 'tail cut lands exactly on a newline')
  assert.ok(!tail.includes(FOREIGN))
  assert.equal(list.includes(FOREIGN), foreign)
  return { r, all: `${r.stdout}\n${r.stderr}` }
}

test('a foreign file outside the 64 KiB tail (cut on a newline) still fails approval as a breach', t => {
  const { r, all } = runLoop(t, true)
  assert.notEqual(r.status, 0, all)
  assert.doesNotMatch(r.stdout, /status=approved/)
  assert.match(all, new RegExp(`independence breach\\): ${FOREIGN}`))
})

test('clean twin: the same oversized parity-only list is approved', t => {
  const { r, all } = runLoop(t, false)
  assert.equal(r.status, 0, all)
  assert.match(r.stdout, /DONE status=approved exit=0/)
  assert.doesNotMatch(all, /independence breach/)
})
