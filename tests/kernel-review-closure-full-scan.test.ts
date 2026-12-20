/**
 * The post-review closure check reads the WHOLE `check-kernel-review.ts --list-pending --json` scan
 * (lib/kernel-review-closure-scan.mts), never `runProcess`'s in-memory OUTPUT_TAIL_BYTES tail: a scan larger than the
 * tail with the CLOSED marker near the start passes; a large scan that genuinely lacks the marker still fails. Real
 * child processes through the real `runProcess`, plus the real `scripts/kernel-review-loop.mjs` end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { closureScanFailures, resetTeedLog } from '../scripts/lib/kernel-review-closure-scan.mts'
import { OUTPUT_TAIL_BYTES, runProcess } from '../scripts/lib/kernel-review-dispatch-process.mts'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const RID = 'k1-closure-full-scan-r1'
const BYPASS = `${RID}-fp`
const LABEL = 'check-kernel-review.ts --list-pending --json'

/** A `--list-pending --json` stand-in: `closed[0]` is `first`, then enough padding entries to outgrow the tail. */
const bigScanScript = (first: string): string => `
const pad = 'x'.repeat(200)
const closed = [{ reviewId: '${first}' }]
for (let i = 0; i < 2 * ${OUTPUT_TAIL_BYTES} / 200; i++) closed.push({ reviewId: 'padding-' + i, note: pad })
console.log(JSON.stringify({ closed, open: [], window: 'all' }, null, 2))
`

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-closure-scan-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function scan(t: TestContext, first: string) {
  const dir = tmp(t)
  writeFileSync(join(dir, 'scan.mjs'), bigScanScript(first))
  const logPath = join(dir, 'list-pending.log')
  writeFileSync(logPath, 'stale bytes from an earlier attempt\n')
  resetTeedLog(logPath)
  const res = await runProcess(process.execPath, [join(dir, 'scan.mjs')], { cwd: dir, logPath })
  assert.equal(res.code, 0, res.output)
  // The regression precondition: the scan outgrew the tail, which lost the opening `{` and the marker.
  assert.equal(res.output.length, OUTPUT_TAIL_BYTES)
  assert.equal(res.output.search(/^\{$/m), -1)
  assert.ok(!res.output.includes(first))
  return closureScanFailures({ logPath, code: res.code, label: LABEL, reviewId: RID })
}

test('a scan larger than the output tail with the CLOSED marker near the start passes', async t => {
  assert.deepEqual(await scan(t, RID), [])
})

test('a large scan that lacks the CLOSED marker still fails closed', async t => {
  const failures = await scan(t, 'some-other-review')
  assert.deepEqual(failures, [`post-review ${RID} is not pending in the scanned history (all)`])
})

test('no output, a non-zero exit, or a truncated document never counts as closed', t => {
  const dir = tmp(t)
  const logPath = join(dir, 'absent.log')
  const args = { logPath, code: 0, label: LABEL, reviewId: RID }
  assert.match(closureScanFailures(args)[0]!, /without a parseable scan/)
  writeFileSync(logPath, `{\n  "closed": [{ "reviewId": "${RID}" }],\n`)
  assert.match(closureScanFailures(args)[0]!, /without a parseable scan/)
  writeFileSync(logPath, `${JSON.stringify({ closed: [{ reviewId: RID }], open: [] }, null, 2)}\n`)
  assert.deepEqual(closureScanFailures(args), [])
  assert.match(closureScanFailures({ ...args, code: 1 })[0]!, /exited 1 without a parseable scan/)
})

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
const msg = 'test(parity): pin ${BYPASS}\\n\\nReviewed-by: claude-opus-5-5 ${BYPASS}\\nCloses-post-review: ${RID}\\n'
execFileSync('git', ['-C', wt, 'commit', '-q', '-m', msg])
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
`

test('the real loop approves a closer whose backlog scan outgrows the output tail', t => {
  const dir = tmp(t)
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
    `if (process.argv.includes('--list-pending')) {${bigScanScript(RID)}}\n`,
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
  const argv = ['--worktree', wt, '--base', base, '--bypass-id', BYPASS, '--review-id', RID]
  argv.push('--max-rounds', '1', '--max-fuzz-fixes', '0', '--fuzz-attested', landed)
  argv.push('--log-dir', join(dir, 'logs'))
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
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /DONE status=approved exit=0/)
  assert.doesNotMatch(`${r.stdout}\n${r.stderr}`, /without a parseable scan/)
})
